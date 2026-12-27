import json
import os
import shutil
import subprocess
import tempfile
import hashlib
import hmac
import logging
import ipaddress
import socket
import re
import shlex
import time
import signal
import uuid
from types import SimpleNamespace
import xml.etree.ElementTree as ET
import requests
from sqlalchemy.exc import SQLAlchemyError
from urllib.parse import quote_plus, urlparse, urlsplit, urlunsplit, parse_qsl, unquote
from datetime import datetime, timezone
from pathlib import Path

from core.csrf_redaction import csrf_value, csrf_pair_field, redact_csrf_data, redact_csrf_text
from core.task_lifetime import (
    TaskLifetime, is_timeout, job_lifetime as _job_lifetime, scan_stop_check as _scan_stop_check,
    bounded_job_wait as _bounded_job_wait,
)
from models import ScanRun, ScanToolRun, Finding, FindingStatusLog, Notification, DastEndpointInventory, PendingCodeChange
from repository.code_context import extract_snippet
from core.secrets_store import decrypt_secret
from dast.dast_preflight import probe_docker_urls, probe_openapi_spec
from dast.dast_config import DEFAULT_ZAP_DOCKER_IMAGE, zap_docker_image
from dast.dast_auth_context import saved_auth_kind
from dast.dast_execution_policy import BASELINE_PUBLIC_ONLY, BASELINE_RESAVE, baseline_auth_blocked
from dast.dast_execution_policy import (BASELINE_EXCLUDE_PATHS,
                                        has_dast_execution_placeholder, is_baseline_navigation,
                                        is_executable_dast_url)
from dast.dast_scope import is_dast_url_in_scope
from dast.dast_auth_discovery import _servers_in_scope
from dast.active_rule_evidence import add_active_rule_observer, read_active_rule_evidence
from dast.passive_receipt import add_passive_observer, read_passive_observer
from repository.route_inventory import _safe_openapi_path, collect_route_candidates
from repository.architecture_analysis import analyze_web_architecture
from repository.runtime_readiness import analyze_runtime_readiness
from dast.dast_runtime import docker_runtime_status, ensure_zap_image_available, preparation_command
from dast.dast_endpoint_inventory import (
    endpoint_inventory_summary, entries_from_discovery, openapi_route_metadata, replace_code_route_entries,
    is_legacy_active_discovery,
    prune_repeated_scope_base_observations, scope_key as dast_inventory_scope_key,
    refresh_endpoint_seed_safety, upsert_endpoint_entries,
)
from .severity_evidence import normalized_scanner_severity, scanner_evidence_state
from .fingerprints import sast_fingerprint, sast_occurrence_fingerprints, stored_sast_fingerprint
from .har_stream import iter_har_entries
from .scan_inventory import ScannerFindings, scanner_evidence, build_inventory, initial_repository_count
from . import code_scanners
from .code_scanners import _find_dependency_line, _not_applicable, _scanner_result_list, resolve_code_scan_scope
from repository.repository_policy import normalize_repository_url
from .git_repository import _git_base_environment, cleanup_repo, clone_repo as _clone_repo
from .scan_errors import ScannerError, ScanStopped, ScanStopUnconfirmed
from .static_scanner_output import run_json_command, scanner_failure_diagnostic


def clone_repo(repo_url: str, token: str = None, commit_hash: str | None = None) -> str:
    """Clone the default branch or the exact revision requested by a Code Scan."""
    return _clone_repo(repo_url, token, commit_hash, normalize_url=normalize_repository_url)


class DastUrlValidationError(ScannerError):
    """A DAST URL failed validation before ZAP could use it."""

    def __init__(self, message, *, code=None):
        super().__init__(message)
        self.code = code


class InvalidScanReport(ScannerError):
    """An incomplete document is not a clean scan."""


def _read_job_report(directory, filename):
    try:
        path = Path(filename)
        if path.is_symlink() or not path.resolve(strict=True).is_relative_to(Path(directory).resolve(strict=True)):
            raise ValueError
        with path.open(encoding="utf-8-sig") as stream:
            report = json.load(stream)
        if not isinstance(report, dict) or not isinstance(report.get("site"), list):
            raise ValueError
        for site in report["site"]:
            if not isinstance(site, dict) or not isinstance(site.get("alerts"), list):
                raise ValueError
            for alert in site["alerts"]:
                if not isinstance(alert, dict) or not isinstance(alert.get("instances"), list):
                    raise ValueError
                if any(not isinstance(item, dict) or not isinstance(item.get("uri"), str)
                       or not item["uri"].strip() for item in alert["instances"]):
                    raise ValueError
        return report
    except (OSError, ValueError, RuntimeError, RecursionError):
        raise InvalidScanReport("Báo cáo công cụ không hợp lệ hoặc chưa ghi xong.") from None


def _run_interruptible(command, *, timeout, env=None, on_stop=None, cwd=None,
                       input_text=None, preparing=False):
    """Run a scanner with cooperative DB-backed stop checks.

    Without a stop context retain subprocess.run compatibility for direct callers.
    on_stop must only return true after the owned Docker container has stopped.
    """
    check = _scan_stop_check.get()
    if check is None:
        return subprocess.run(command, capture_output=True, text=True, encoding="utf-8",
                              errors="replace", timeout=timeout, env=env, cwd=cwd, input=input_text), False
    if check():
        raise ScanStopped()
    process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               stdin=subprocess.PIPE if input_text is not None else None,
                               text=True, encoding="utf-8", errors="replace", env=env,
                               cwd=cwd, start_new_session=(os.name != "nt"))
    job = _windows_scanner_job(process) if os.name == "nt" and not on_stop else None
    deadline = time.monotonic() + timeout
    lifetime = _job_lifetime.get()
    if lifetime and not preparing:
        lifetime.mark("process_started")
    shutdown_started = False

    def shutdown(save):
        nonlocal shutdown_started
        shutdown_started = True
        if lifetime:
            lifetime.mark("stop_started")
        confirmed = False
        for snapshot in ((True, False) if save and on_stop else (False,)):
            try:
                confirmed = on_stop(snapshot) if on_stop else _terminate_scanner(process, job)
            except Exception:
                # Do not persist command arguments or retry a snapshot.
                confirmed = False
            if confirmed:
                break
        try:
            if not confirmed and process.poll() is None:
                process.kill()
            try:
                output = process.communicate(timeout=10 if confirmed else 5)
            except subprocess.TimeoutExpired:
                process.kill()
                output = process.communicate(timeout=5)
        except (OSError, subprocess.TimeoutExpired):
            confirmed = False
        if not confirmed or process.poll() is None:
            raise ScanStopUnconfirmed("Chưa xác nhận được công cụ đã dừng.") from None
        if lifetime:
            lifetime.mark("stop_confirmed")
        return output

    try:
        while True:
            wait = min(0.75, max(0.01, deadline - time.monotonic()))
            try:
                data, input_text = input_text, None
                stdout, stderr = process.communicate(timeout=lifetime.wait(wait) if lifetime else wait,
                                                     **({"input": data} if data is not None else {}))
                if lifetime and not preparing:
                    lifetime.mark("process_returned")
                return subprocess.CompletedProcess(command, process.returncode, stdout, stderr), False
            except subprocess.TimeoutExpired:
                if preparing and check():
                    shutdown(False)
                    raise ScanStopped()
                if time.monotonic() >= deadline:
                    if lifetime:
                        lifetime.mark("tool_timeout")
                    shutdown(False)
                    raise subprocess.TimeoutExpired(command, timeout) from None
                if not preparing and check():
                    stdout, stderr = shutdown(True)
                    if not on_stop:
                        raise ScanStopped()
                    return subprocess.CompletedProcess(command, process.returncode, stdout, stderr), True
    finally:
        try:
            if not shutdown_started and process.poll() is None:
                shutdown(False)
        finally:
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
    status = docker_runtime_status(force=True, timeout=_bounded_job_wait(20))
    _bounded_job_wait(20)
    if status["state"] != "ready":
        raise ScannerError(status["message"])
    try:
        ensure_zap_image_available(
            zap_docker_image(), timeout=_bounded_env_int("ZAP_IMAGE_PULL_TIMEOUT", 480, 60, 900),
            **({"bound_wait": _bounded_job_wait} if _job_lifetime.get() is not None else {}),
        )
    except ScanStopUnconfirmed:
        raise
    except RuntimeError as error:
        raise ScannerError(str(error)) from error


def _run_json_command(command: list[str], tool_name: str, timeout: int, *, cwd: str | None = None) -> dict:
    return run_json_command(
        command, tool_name, timeout, cwd=cwd, run_interruptible=_run_interruptible,
        diagnostic=_scanner_failure_diagnostic,
    )


def _scanner_failure_diagnostic(tool_name: str, stdout: str | None, stderr: str | None) -> str:
    return scanner_failure_diagnostic(tool_name, stdout, stderr, redact=_redact_scan_diagnostic)


def run_bandit(repo_path: str, scan_targets: list[str] | None = None,
               exclude_patterns: list[str] | None = None, include_tests: bool | None = None) -> list[dict]:
    return code_scanners.run_bandit(
        repo_path, scan_targets, exclude_patterns, include_tests, run_json_command=_run_json_command,
    )


def run_semgrep(repo_path: str, scan_targets: list[str] | None = None,
                exclude_patterns: list[str] | None = None, include_tests: bool | None = None) -> list[dict]:
    return code_scanners.run_semgrep(
        repo_path, scan_targets, exclude_patterns, include_tests, run_json_command=_run_json_command,
    )


def run_osv_scanner(repo_path: str, scan_targets: list[str] | None = None) -> list[dict]:
    return code_scanners.run_osv_scanner(repo_path, scan_targets, run_json_command=_run_json_command)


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
    if not is_dast_url_in_scope(url, url):
        raise ScannerError("URL DAST chứa đường dẫn hoặc thông tin truy cập không hợp lệ")
    normalized = normalize_dast_target(url)
    parsed = urlparse(url.strip())
    hostname = parsed.hostname or ""
    from core.security import environment_is_production
    default_private = "0" if environment_is_production() else "1"
    allow_private = os.environ.get("DAST_ALLOW_PRIVATE_TARGETS", default_private) == "1"
    if (environment_is_production() and not allow_private
            and os.environ.get("SENTRIAI_DAST_EGRESS_PROTECTED") != "1"):
        raise ScannerError("DAST public bị khóa: cần kiểm soát mạng đầu ra cho worker và ZAP trước khi bật.")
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
        raise DastUrlValidationError("Origin bổ sung chỉ gồm giao thức, hostname và cổng; không nhập đường dẫn hoặc tham số.")
    return validate_dast_target(value.strip()).rstrip("/")


def _in_any_dast_scope(url, targets):
    return any(_is_dast_url_in_scope(url, target) for target in targets if target)


def _repository_openapi_seed_origins(route, target, extra_origin):
    """Map only explicitly declared repository-spec servers to authorized scope."""
    if not isinstance(route, dict) or not isinstance(route.get("path"), str):
        return {}
    result = {}
    for base in route.get("server_bases", []) if isinstance(route.get("server_bases"), list) else []:
        if not isinstance(base, str):
            continue
        try:
            parts = urlsplit(base)
        except ValueError:
            continue
        path = (parts.path.rstrip("/") + route["path"]) or "/"
        candidate = urlunsplit((parts.scheme, parts.netloc, path, "", ""))
        safe = _safe_dast_seed_url(candidate, (target, extra_origin))
        if not safe:
            continue
        if _is_dast_url_in_scope(safe, target):
            result[safe] = "target"
        elif extra_origin and _is_dast_url_in_scope(safe, extra_origin):
            result[safe] = "extra"
    return result


def _repository_openapi_seed_urls(route, target, extra_origin, allowed_origin=None):
    """Return exact in-scope GET URLs derived from explicit repository servers."""
    mapped = _repository_openapi_seed_origins(route, target, extra_origin)
    wanted_scope = ("target" if allowed_origin == target else
                    "extra" if extra_origin and allowed_origin == extra_origin else None)
    return [url for url, scope in mapped.items() if wanted_scope is None or scope == wanted_scope]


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
    if (any(marker in decoded_path for marker in ("{", "}", "<", ">", "*"))
            or re.search(r'(?:^|/):[A-Za-z_]', decoded_path)):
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


def _active_only_inventory_keys(session, project_id, target, extra_origin, repository_generation):
    """Identify historical cache entries supported only by Active requests."""
    known, active_only = set(), set()
    runs = (session.query(ScanRun).filter(
        ScanRun.project_id == project_id, ScanRun.repository_generation == repository_generation,
        ScanRun.scan_scope == "dast", ScanRun.status.in_(["completed", "partial", "stopped"]),
    ).all())
    def entry_keys(entries):
        return {(item["origin_scope"], item["target_key"], item["method"], item["path"]) for item in entries}
    for run in runs:
        try:
            saved_target = validate_dast_target(run.dast_target_snapshot or "")
            if saved_target != target:
                continue
            data = json.loads(run.dast_discovery_json or "{}")
            if not isinstance(data, dict):
                continue
            discovered = entry_keys(entries_from_discovery(data, target, extra_origin))
            if is_legacy_active_discovery(run, data):
                active_only.update(discovered)
            else:
                known.update(discovered)
            receipt = data.get("active_routes")
            if isinstance(receipt, dict) and receipt.get("evidence") == "zap_har_after_active_marker":
                active_only.update(entry_keys(entries_from_discovery(
                    {"requests": {"items": receipt.get("attempted", [])}}, target, extra_origin)))
        except (ScannerError, ValueError, TypeError, AttributeError):
            continue
    return active_only - known


def _prune_active_only_inventory(session, project_id, target, extra_origin, repository_generation):
    """Remove derived entries attributable only to Active request URLs."""
    only_probes = _active_only_inventory_keys(session, project_id, target, extra_origin, repository_generation)
    if not only_probes:
        return
    for record in session.query(DastEndpointInventory).filter_by(
            project_id=project_id, repository_generation=repository_generation).all():
        key = (record.origin_scope, record.target_key, record.method, record.path)
        if key in only_probes and not record.source_code and not record.source_openapi:
            session.delete(record)
    session.flush()


def _bootstrap_dast_endpoint_inventory(session, project_id, target, extra_origin=None,
                                       repository_generation=1):
    """Import compatible historic evidence once, for projects created pre-inventory.

    Data recorded for another target
    is never imported. Later DAST scans write directly to the inventory; each
    Code Scan replaces static code candidates with its current route list.
    """
    # Repair derived inventory state before use.
    prune_repeated_scope_base_observations(
        session, project_id, target, extra_origin, repository_generation,
    )
    _prune_active_only_inventory(session, project_id, target, extra_origin, repository_generation)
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
                              ScanRun.status == "completed")
                      .order_by(ScanRun.created_at.asc()).all())
        for run in historical:
            try:
                historic_target = validate_dast_target(run.dast_target_snapshot or "")
                compatible = (_is_dast_url_in_scope(historic_target, target) and
                              _is_dast_url_in_scope(target, historic_target))
                discovery = json.loads(run.dast_discovery_json or "{}")
            except (ScannerError, TypeError, ValueError):
                continue
            if compatible and not is_legacy_active_discovery(run, discovery):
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


def _dast_seed_guidance(session, project_id, target, extra_origin=None, repository_generation=1,
                        *, auth=None, isolate_context=False):
    """Build GET seeds from the compatible project-level endpoint inventory.

    Inventory records are hints, not a ZAP session resume or proof of Active
    Scan. Every run creates a fresh ZAP session and authenticates again;
    discovery still runs independently of these navigation hints.
    """
    _bootstrap_dast_endpoint_inventory(session, project_id, target, extra_origin, repository_generation)
    discarded_malformed = prune_repeated_scope_base_observations(
        session, project_id, target, extra_origin, repository_generation,
    )
    metadata = {
        "version": 4, "limit": None, "previous_dast_run_id": None,
        "code_run_id": None, "from_previous_dast": 0, "from_code_routes": 0,
        "code_commit_hash": None, "latest_push_commit": None,
        "from_previous_discovered_urls": 0, "from_sast_priority_routes": 0,
        "from_unobserved_catalogue": 0, "from_observed_inventory": 0,
        "skipped_dynamic_code_routes": 0, "from_endpoint_inventory": 0,
        "discarded_malformed_inventory_paths": discarded_malformed,
        "inventory_total": 0, "inventory_observed_by_zap": 0,
        "inventory_code_routes": 0, "inventory_not_observed_before": 0,
        "inventory_needs_manual_input_before": 0, "architecture_classification": None,
        "architecture_confidence": None, "architecture_client_spider_hint": False,
        "architecture_openapi_probe_hint": False,
        "repository_api_documents": {},
        # Safe, path-only snapshot of the exact routes used for this run.
        "seed_routes": [],
        "code_route_candidates": [], "inventory_candidates": [],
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
    routes = []
    if latest_code:
        try:
            coverage = json.loads(latest_code.code_coverage_json or "{}")
            route_catalog = coverage.get("routes", {})
            routes = route_catalog.get("items", []) if isinstance(route_catalog, dict) else []
            api_catalog = route_catalog.get("api_documents", {}) if isinstance(route_catalog, dict) else {}
            if isinstance(api_catalog, dict):
                metadata["repository_api_documents"] = {
                    key: api_catalog.get(key) for key in (
                        "documents_found", "documents_valid", "documents_rejected", "operation_count",
                        "endpoint_count", "duplicate_operations", "duplicate_with_source_routes", "methods",
                    )
                }
                metadata["repository_api_documents"]["documents"] = [
                    {key: item.get(key) for key in ("file", "valid", "reason", "version",
                                                    "endpoint_count", "operation_count", "methods",
                                                    "duplicate_operations", "server_states", "server_bases")}
                    for item in api_catalog.get("documents", []) if isinstance(item, dict)
                ]
            architecture = coverage.get("architecture", {})
            metadata["code_run_id"] = latest_code.id
            if isinstance(latest_code.commit_hash, str) and re.fullmatch(r"[0-9a-f]{40}", latest_code.commit_hash):
                metadata["code_commit_hash"] = latest_code.commit_hash
            if isinstance(architecture, dict) and architecture.get("classification") in {
                "traditional_mpa", "spa", "full_stack_hybrid", "spa_separate_backend",
                "api_service_or_unknown", "unknown",
            }:
                metadata["architecture_classification"] = architecture["classification"]
                metadata["architecture_confidence"] = architecture.get("confidence")
                metadata["architecture_client_spider_hint"] = bool(architecture.get("client_spider_hint"))
                metadata["architecture_openapi_probe_hint"] = bool(architecture.get("openapi_probe_hint"))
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

    routes = routes if isinstance(routes, list) else []
    target_key, extra_key = dast_inventory_scope_key(target), dast_inventory_scope_key(extra_origin)
    latest_push = (session.query(PendingCodeChange).filter_by(project_id=project_id)
                   .order_by(PendingCodeChange.received_at.desc(), PendingCodeChange.id.desc()).first())
    if latest_push and isinstance(latest_push.after_commit, str) and re.fullmatch(r"[0-9a-f]{40}", latest_push.after_commit):
        metadata["latest_push_commit"] = latest_push.after_commit
    compatible_observations = {}
    prior_request_keys, comparable_history, comparable_runs = set(), True, 0
    if isolate_context:
        code_revision = metadata["code_commit_hash"] or metadata["code_run_id"]
        context_key = _dast_auth_context_key(project_id, auth, code_revision, target, extra_origin,
                                             metadata["latest_push_commit"])
        metadata["auth_context_key"] = context_key
        historical = (session.query(ScanRun).filter(
            ScanRun.project_id == project_id, ScanRun.repository_generation == repository_generation,
            ScanRun.scan_scope == "dast", ScanRun.status == "completed",
        ).order_by(ScanRun.created_at.asc(), ScanRun.id.asc()).all())
        authorization_kind = "authenticated" if auth else "public"
        for run in historical:
            try:
                run_target = validate_dast_target(run.dast_target_snapshot)
                if run_target != target:
                    continue
                saved = json.loads(run.dast_discovery_json or "{}")
                if not isinstance(saved, dict):
                    continue
                if is_legacy_active_discovery(run, saved):
                    continue
                saved_context = saved.get("auth_context_key")
                same_context = bool(context_key and saved_context == context_key)
                saved_kind = saved_auth_kind(run)
                if saved_kind not in {authorization_kind, "unknown"}:
                    continue
                if not same_context and (auth or saved_context or saved_kind != "public"):
                    continue
                for entry in entries_from_discovery(saved, target, extra_origin):
                    if entry.get("source") not in {"dast", "dast_url"}:
                        continue
                    key = (entry["origin_scope"], entry["target_key"], entry["method"], entry["path"])
                    compatible_observations[key] = run.id
                if not context_key or saved.get("auth_context_key") != context_key:
                    continue
                comparable_runs += 1
                request_data = saved.get("requests")
                if (not isinstance(request_data, dict) or request_data.get("truncated")
                        or not isinstance(request_data.get("items"), list)):
                    comparable_history = False
                else:
                    for item in request_data["items"]:
                        if isinstance(item, dict) and isinstance(item.get("method"), str):
                            key = _active_route_url_key(item["method"], item.get("url"))
                            if key:
                                prior_request_keys.add(key)
            except (ScannerError, TypeError, ValueError, AttributeError):
                continue
        metadata["_prior_request_keys"] = sorted(prior_request_keys)
        metadata["_prior_request_comparable"] = bool(comparable_runs and comparable_history)
    records = (session.query(DastEndpointInventory)
               .filter_by(project_id=project_id, repository_generation=repository_generation).all())
    applicable = []
    candidate_scopes = {}
    blocked_history = False

    def _record_seed_urls(record, origin):
        fallback = _dast_seed_url_from_inventory_path(origin, record.path, (target, extra_origin))
        if record.origin_scope != "auto" or not record.source_openapi:
            return [fallback] if fallback else []
        matching_api_routes = [route for route in routes if isinstance(route, dict)
                               and str(route.get("method") or "").upper() == record.method
                               and route.get("path") == record.path
                               and (route.get("source_kind") == "repository_openapi" or
                                    "repository_openapi" in (route.get("source_kinds") or []))]
        explicit = []
        declared_base = any(route.get("server_bases") for route in matching_api_routes)
        for route in matching_api_routes:
            explicit.extend(_repository_openapi_seed_urls(route, target, extra_origin, origin))
        explicit = list(dict.fromkeys(explicit))
        if explicit:
            return explicit
        if not record.source_code or declared_base:
            return []
        return [fallback] if fallback else []

    for record in records:
        origin = None
        if record.origin_scope == "target" and record.target_key == target_key:
            origin = target
        elif record.origin_scope == "extra" and extra_origin and record.target_key == extra_key:
            origin = extra_origin
        elif record.origin_scope == "auto":
            matching_code = [route for route in routes if isinstance(route, dict)
                             and str(route.get('method') or '').upper() == record.method
                             and route.get('path') == record.path]
            explicit_origins = {}
            for route in matching_code:
                explicit_origins.update(_repository_openapi_seed_origins(route, target, extra_origin))
            has_declared_api_server = any(route.get("server_bases") for route in matching_code)
            if len(explicit_origins) == 1:
                origin = target if next(iter(explicit_origins.values())) == "target" else extra_origin
            elif (not explicit_origins and not has_declared_api_server and not extra_origin and matching_code and
                  all(route.get("source_kind") != "repository_openapi" and
                      route.get("mount_unknown") is False for route in matching_code) and
                  (auth or not any(route.get('auth_required') for route in matching_code))):
                origin = target
        observation_key = (record.origin_scope, record.target_key, record.method, record.path)
        incompatible = (isolate_context and record.source_dast
                        and observation_key not in compatible_observations)
        candidate_urls = (_record_seed_urls(record, origin)
                          if origin and record.method == 'GET' and record.seed_eligible and not incompatible else [])
        safe_urls = ([] if has_dast_execution_placeholder(record.path) else
                     [url for url in candidate_urls if is_executable_dast_url(url)])
        blocked_history |= len(safe_urls) != len(candidate_urls)
        if record.source_dast or record.source_openapi:
            sources = (['OpenAPI'] if record.source_openapi else []) + (['DAST trước'] if record.source_dast else [])
            safe_url = safe_urls[0] if len(safe_urls) == 1 else None
            if incompatible:
                reason = 'Thiếu bằng chứng khám phá cùng phạm vi và ngữ cảnh xác thực.'
            elif not origin:
                reason = 'Chưa xác định origin được phép hoặc ngoài phạm vi.'
            elif record.method != 'GET':
                reason = 'Chỉ chọn GET; không tự gửi phương thức thay đổi dữ liệu.'
            elif not record.seed_eligible:
                reason = 'Đường dẫn động hoặc không đủ điều kiện an toàn.'
            elif not safe_url and len(safe_urls) > 1:
                reason = 'Nhiều origin hoặc base path API cùng khớp; chưa chọn seed duy nhất.'
            elif not safe_url:
                reason = 'Đường dẫn không hợp lệ hoặc ngoài phạm vi.'
            else:
                reason = 'GET hợp lệ trong phạm vi.'
            metadata['inventory_candidates'].append({
                'method': record.method, 'path': record.path,
                'origin_scope': ('target' if origin == target else 'extra') if origin else None,
                'sources': sources, 'eligible': bool(safe_url), 'reason': reason,
            })
        if safe_urls:
            applicable.append((record, safe_urls))
            # Keep the resolved scope separate from the list of URL values.
            scope = "target" if origin == target else "extra"
            candidate_scopes.setdefault((record.method, record.path), set()).add(scope)

    if blocked_history:
        metadata["_blocked_history_urls"] = True

    def _seed_priority(item):
        record, _urls = item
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
    eligible_urls, eligible_seen = [], set()
    for _record, urls in applicable:
        for safe in urls:
            if safe not in eligible_seen:
                eligible_urls.append(safe)
                eligible_seen.add(safe)
    ordered, added_urls = [], set()
    for record, safe_urls in applicable:
        for safe in safe_urls:
            if safe not in added_urls:
                ordered.append(safe)
                added_urls.add(safe)
        metadata["from_endpoint_inventory"] += len(safe_urls)
        observation_key = (record.origin_scope, record.target_key, record.method, record.path)
        compatible_run_id = (compatible_observations.get(observation_key) if isolate_context
                             else record.last_seen_run_id)
        observed_here = bool(record.observed_by_zap and (not isolate_context or compatible_run_id))
        if (record.source_code or record.source_openapi) and not observed_here:
            metadata["from_unobserved_catalogue"] += 1
        elif observed_here:
            metadata["from_observed_inventory"] += 1
        if record.source_dast and (not isolate_context or compatible_run_id):
            if record.source_site_tree:
                metadata["from_previous_discovered_urls"] += 1
            else:
                metadata["from_previous_dast"] += 1
            metadata["previous_dast_run_id"] = max(
                metadata["previous_dast_run_id"] or 0, compatible_run_id or 0) or None
        if record.source_code:
            metadata["from_code_routes"] += 1
            if (record.method, record.path) in priority_routes:
                metadata["from_sast_priority_routes"] += 1
        sources = []
        if record.source_code:
            sources.append("Route Code Scan")
        if record.source_openapi:
            sources.append("OpenAPI")
        if record.source_dast and (not isolate_context or compatible_run_id):
            sources.append("DAST trước")
        matching_catalog_routes = [route for route in routes if isinstance(route, dict)
                                   and str(route.get("method") or "").upper() == record.method
                                   and route.get("path") == record.path]
        source_files = []
        for route in matching_catalog_routes:
            values = ([route.get("file")] if isinstance(route.get("file"), str) else [])
            values.extend(route.get("openapi_files", []) if isinstance(route.get("openapi_files"), list) else [])
            for value in values:
                if isinstance(value, str) and value not in source_files:
                    source_files.append(value[:500])
        metadata["seed_routes"].extend({
            "method": record.method,
            "path": record.path,
            "origin_scope": record.origin_scope,
            "sources": sources or ["Inventory"],
            **({"source_files": source_files} if source_files else {}),
            "url": seed_url,
            "sast_priority": (record.method, record.path) in priority_routes,
            "observed_by_zap": bool(record.observed_by_zap and (not isolate_context or compatible_run_id)),
            "_source_run_id": compatible_run_id if record.source_dast else None,
            "_source_site_tree": bool(record.source_dast and record.source_site_tree),
        } for seed_url in safe_urls)

    summary = endpoint_inventory_summary(session, project_id, repository_generation)
    for route in routes if isinstance(routes, list) else []:
        if not isinstance(route, dict):
            continue
        method, path = str(route.get('method') or 'UNKNOWN').upper(), route.get('path')
        if not isinstance(path, str) or not path.startswith('/') or '?' in path or '#' in path:
            metadata['code_route_candidates'].append({
                'method': method, 'path': '/', 'file': str(route.get('file') or '')[:500],
                'origin_scope': None, 'eligible': False,
                'reason': 'Đường dẫn không hợp lệ hoặc có query/fragment.',
                'auth_required': bool(route.get('auth_required')),
            })
            continue
        explicit_origins = _repository_openapi_seed_origins(route, target, extra_origin)
        route_source_kinds = set(route.get("source_kinds", [])) if isinstance(route.get("source_kinds"), list) else set()
        if route.get("source_kind"):
            route_source_kinds.add(route.get("source_kind"))
        repository_api_only = route_source_kinds == {"repository_openapi"}
        possible = (set(explicit_origins.values()) if repository_api_only
                    else candidate_scopes.get((method, path), set()))
        if method != 'GET':
            reason = 'Chỉ dùng GET làm seed; không tự gửi phương thức này.'
        elif re.search(r'[:{}<>*]', path):
            reason = 'Đường dẫn có tham số động.'
        elif route.get('auth_required') and not auth:
            reason = 'Mã nguồn cho thấy route cần đăng nhập.'
        elif repository_api_only and not route.get("server_bases"):
            reason = 'Tệp API không khai báo origin tuyệt đối; không suy đoán target.'
        elif repository_api_only and not explicit_origins:
            reason = 'Origin trong tệp API không khớp target hoặc backend được cấp quyền.'
        elif repository_api_only and len(explicit_origins) > 1:
            reason = 'Tài liệu API khai báo nhiều URL server; chưa có căn cứ chọn một URL.'
        elif not possible and route.get('mount_unknown') is not False:
            reason = 'Chưa xác định được prefix từ mã nguồn.'
        elif not possible and extra_origin:
            reason = 'Chưa xác định được origin frontend hoặc backend.'
        elif len(possible) > 1:
            reason = 'Đường dẫn xuất hiện ở nhiều origin; cần đối chiếu.'
        elif not possible:
            reason = 'Ngoài phạm vi hoặc chưa đủ điều kiện an toàn.'
        else:
            reason = 'GET có căn cứ trong phạm vi.'
        origin_scope = next(iter(possible)) if len(possible) == 1 else None
        selected_scope = target if origin_scope == "target" else extra_origin if origin_scope == "extra" else None
        if repository_api_only:
            api_urls = list(explicit_origins)
            url = api_urls[0] if len(api_urls) == 1 else None
        elif selected_scope and route.get("server_bases"):
            api_urls = _repository_openapi_seed_urls(route, target, extra_origin, selected_scope)
            url = api_urls[0] if len(api_urls) == 1 else None
        else:
            url = _dast_seed_url_from_inventory_path(selected_scope, path, (target, extra_origin)) if selected_scope else None
        is_eligible = bool(url and url in eligible_seen and method == 'GET' and
                           not (route.get('auth_required') and not auth))
        metadata['code_route_candidates'].append({
            'method': method, 'path': path[:500], 'file': str(route.get('file') or '')[:500],
            'source_kind': str(route.get('source_kind') or 'source_code'),
            'source_files': list(dict.fromkeys(
                ([str(route.get('file'))[:500]] if isinstance(route.get('file'), str) else []) +
                [str(value)[:500] for value in route.get('openapi_files', [])
                 if isinstance(value, str)])),
            'source_bases': list(dict.fromkeys(str(value)[:500] for value in route.get('server_bases', [])
                                               if isinstance(value, str))),
            'origin_scope': origin_scope,
            'eligible': is_eligible, 'reason': reason, 'auth_required': bool(route.get('auth_required')),
        })
    metadata["inventory_total"] = summary["total"]
    metadata["inventory_observed_by_zap"] = summary["observed_by_zap"]
    metadata["inventory_code_routes"] = summary["from_code"]
    metadata["inventory_not_observed_before"] = summary["not_observed"]
    metadata["inventory_needs_manual_input_before"] = summary["needs_manual_input"]
    metadata["total"] = len(ordered)
    return {"urls": ordered, "metadata": metadata, "eligible_urls": eligible_urls}


def _active_route_url_key(method, url):
    """Return the non-sensitive identity used for Active-route history."""
    if not isinstance(url, str):
        return None
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    if (parts.scheme.lower() not in {"http", "https"} or not parts.netloc or
            parts.username or parts.password):
        return None
    segments, prior_sensitive = [], False
    for segment in (parts.path or "/").split("/"):
        decoded = unquote(segment)
        if (prior_sensitive or "@" in decoded or len(decoded) > 24 or decoded.isdigit()
                or re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F-]{27,}", decoded)
                or not re.fullmatch(r"[a-zA-Z0-9._~-]*", decoded)):
            segment = "{value}"
        segments.append(segment)
        prior_sensitive = bool(re.search(r"(?i)(?:token|secret|password|reset|verification|activate|invite)", decoded))
    path = "/".join(segments) or "/"
    return str(method or "GET").upper(), urlunsplit((
        parts.scheme.lower(), parts.netloc.lower(), path, "", "",
    ))


def _active_route_private_id(method, url):
    """Match exact paths without retaining sensitive path segments."""
    secret = os.environ.get("SECRETS_ENCRYPTION_KEY") or os.environ.get("FLASK_SECRET_KEY")
    if not secret or not isinstance(url, str):
        return None
    try:
        parts = urlsplit(url)
        if (parts.scheme.lower() not in {"http", "https"} or not parts.netloc
                or parts.username or parts.password or "{" in parts.path or "}" in parts.path):
            return None
        value = [str(method or "GET").upper(), parts.scheme.lower(), parts.netloc.lower(), parts.path or "/"]
        return hmac.new(secret.encode("utf-8"), json.dumps(value, ensure_ascii=False).encode("utf-8"),
                        hashlib.sha256).hexdigest()
    except ValueError:
        return None


def _dast_auth_context_key(project_id, auth, code_run_id, target=None, extra_origin=None, latest_push_commit=None):
    """Identify comparable scan contexts without storing account credentials."""
    secret = os.environ.get("SECRETS_ENCRYPTION_KEY") or os.environ.get("FLASK_SECRET_KEY")
    if not secret:
        return None
    auth = auth if isinstance(auth, dict) else {}
    identity = [project_id, code_run_id, latest_push_commit, target, extra_origin, auth.get("mode") or "public",
                auth.get("username") or "", auth.get("login_url") or "",
                auth.get("verify_url") or "", auth.get("header_name") or ""]
    return hmac.new(secret.encode("utf-8"), json.dumps(identity, ensure_ascii=False).encode("utf-8"),
                    hashlib.sha256).hexdigest()


def _active_attempted_routes_from_history(session, project_id, repository_generation,
                                          target_snapshot, *, context_key=None, require_context=False,
                                          for_display=False):
    """Read only ZAP Active receipts from compatible, retained DAST runs.

    A route is considered attempted solely when the post-Active HAR contained
    ZAP's scan marker.  Planned routes and discovery traffic are intentionally
    excluded: a timeout or a stopped scan must not make a route look tested.
    """
    attempted, source_runs, last_run_for_route = set(), [], {}
    runs = (session.query(ScanRun)
            .filter(ScanRun.project_id == project_id,
                    ScanRun.repository_generation == repository_generation,
                    ScanRun.scan_scope == "dast",
                    ScanRun.scan_profile == "active",
                    ScanRun.dast_target_snapshot == target_snapshot,
                    ScanRun.status.in_(("completed", "partial", "stopped")))
            .order_by(ScanRun.created_at.asc(), ScanRun.id.asc()).all())
    for run in runs:
        try:
            discovery = json.loads(run.dast_discovery_json or "{}")
            active_routes = discovery.get("active_routes", {})
            if (not isinstance(active_routes, dict) or not active_routes.get("receipt_available")
                    or active_routes.get("evidence") != "zap_har_after_active_marker"):
                continue
            if require_context and (not context_key or not isinstance(active_routes, dict)
                    or active_routes.get("context_key") != context_key
                    or run.status != "completed" or not active_routes.get("receipt_available")
                    or active_routes.get("evidence") != "zap_har_after_active_marker"):
                continue
            from dast.dast_coverage import displayed_active_requests, matched_active_requests
            items = (displayed_active_requests(discovery) if for_display else matched_active_requests(discovery))
        except (TypeError, ValueError, AttributeError):
            continue
        run_added = False
        for item in items if isinstance(items, list) else []:
            if not isinstance(item, dict):
                continue
            key = _active_route_url_key(item.get("method"), item.get("url"))
            if key is not None:
                route_id = item.get("route_id")
                if isinstance(route_id, str) and re.fullmatch(r"[0-9a-f]{64}", route_id):
                    key = (key[0], "hmac:" + route_id)
                elif "{value}" in key[1]:
                    continue
                attempted.add(key)
                last_run_for_route[key] = run.id
                run_added = True
        if run_added:
            source_runs.append(run.id)
    return attempted, source_runs, last_run_for_route


def _latest_dast_get_statuses(session, project_id, repository_generation, target_snapshot, context_key):
    """Use the latest observed GET status within the same scan context."""
    if not context_key:
        return {}
    statuses = {}
    runs = (session.query(ScanRun)
            .filter(ScanRun.project_id == project_id,
                    ScanRun.repository_generation == repository_generation,
                    ScanRun.scan_scope == "dast", ScanRun.status == "completed",
                    ScanRun.dast_target_snapshot == target_snapshot)
            .order_by(ScanRun.created_at.desc(), ScanRun.id.desc()).all())
    for run in runs:
        try:
            discovery = json.loads(run.dast_discovery_json or "{}")
            if not isinstance(discovery, dict) or discovery.get("auth_context_key") != context_key:
                continue
            requests = discovery.get("requests") or {}
            items = requests.get("items", []) if isinstance(requests, dict) else []
            observed = {}
            for item in items if isinstance(items, list) else []:
                if not isinstance(item, dict) or str(item.get("method") or "").upper() != "GET":
                    continue
                key = _active_route_url_key("GET", item.get("url"))
                if not key or "{value}" in key[1] or key in statuses:
                    continue
                values = item.get("http_statuses")
                current = observed.setdefault(key, set())
                if isinstance(values, list):
                    current.update(value for value in values if isinstance(value, int)
                                   and not isinstance(value, bool) and 100 <= value <= 599)
            statuses.update(observed)
        except (ValueError, TypeError, AttributeError):
            continue
    return statuses


def _dast_active_guidance(session, project_id, target, extra_origin, repository_generation,
                          target_snapshot, scan_preset, *, context_key=None, allowed_seed_urls=None):
    """Choose Active routes without treating discovery as Active evidence.

    Short profiles reuse only safe GET route metadata and prefer paths with no
    previous Active receipt.  A pending-verification DAST finding is placed
    first, so a repair can be checked again.  Deep remains full-scope by
    design and therefore never excludes a route merely because it appeared in
    an earlier run.
    """
    attempted, source_runs, last_run_for_route = _active_attempted_routes_from_history(
        session, project_id, repository_generation, target_snapshot,
        context_key=context_key, require_context=True,
    )
    exact_attempted = {key for key in attempted if "{value}" not in key[1]}
    def was_attempted(method, url):
        route_id = _active_route_private_id(method, url)
        key = _active_route_url_key(method, url)
        return bool((route_id and (method, "hmac:" + route_id) in exact_attempted)
                    or (key and "{value}" not in key[1] and key in exact_attempted))
    metadata = {
        "version": 1,
        "mode": "full_scope" if scan_preset == "deep" else "incremental",
        "planned": [],
        "planned_total": 0,
        "previously_attempted_total": len(attempted),
        "previous_active_run_id": source_runs[-1] if source_runs else None,
        "context_key": context_key,
        "eligible_total": 0,
        "verification_priority_total": 0,
        "previous_attempted": [],
        "deferred": [],
    }
    metadata["previous_attempted"] = [
        {"method": method, "url": url, "run_id": last_run_for_route.get((method, url))}
        for method, url in sorted(attempted) if not url.startswith("hmac:")
    ]
    target_key, extra_key = dast_inventory_scope_key(target), dast_inventory_scope_key(extra_origin)
    recent_statuses = _latest_dast_get_statuses(
        session, project_id, repository_generation, target_snapshot, context_key)
    records = (session.query(DastEndpointInventory)
               .filter_by(project_id=project_id, repository_generation=repository_generation).all())
    candidates = []
    observed_methods = {}
    allowed_seeds = set(allowed_seed_urls) if allowed_seed_urls is not None else None
    for record in records:
        origin = None
        if record.origin_scope == "target" and record.target_key == target_key:
            origin = target
        elif record.origin_scope == "extra" and extra_origin and record.target_key == extra_key:
            origin = extra_origin
        elif record.origin_scope == "auto":
            origin = extra_origin if extra_origin and re.match(r"^/api(?:/|$)", record.path, re.I) else target
        if not origin:
            continue
        raw_url = _dast_seed_url_from_inventory_path(origin, record.path, (target, extra_origin))
        if raw_url:
            observed_methods.setdefault(raw_url, set()).add(record.method)
        if record.method != "GET" or not record.seed_eligible:
            continue
        # Inventory preserves discovery history. Only keep a route if it is
        # still safe to hand to an automated Active requestor.
        url = raw_url
        if allowed_seeds is not None and url not in allowed_seeds:
            continue
        key = _active_route_url_key("GET", url)
        if scan_preset != "deep" and key and recent_statuses.get(key) == {404}:
            continue
        if url and key:
            if not is_executable_dast_url(url) or has_dast_execution_placeholder(record.path):
                metadata["_blocked_history_urls"] = True
                continue
            candidates.append((record, url, key))
    metadata["eligible_total"] = len({(record.method, url) for record, url, _key in candidates})
    for _record, url, key in candidates:
        route_id = _active_route_private_id("GET", url)
        history_key = ("GET", "hmac:" + route_id) if route_id else None
        if history_key in last_run_for_route:
            metadata["previous_attempted"].append({
                "method": "GET", "url": key[1], "route_id": route_id,
                "run_id": last_run_for_route[history_key],
            })

    # Find safe routes that need a targeted verification after a claimed fix.
    verification_urls = set()
    pending = (session.query(Finding).join(ScanRun)
               .filter(ScanRun.project_id == project_id,
                       ScanRun.repository_generation == repository_generation,
                       ScanRun.scan_scope == "dast",
                       ScanRun.dast_target_snapshot == target_snapshot,
                       Finding.status == "pending_verification").all())
    for finding in pending:
        locations = [finding.file_path]
        try:
            raw = json.loads(finding.raw_output or "{}")
            instances = raw.get("related_instances", []) if isinstance(raw, dict) else []
            locations.extend(item.get("uri") for item in instances if isinstance(item, dict))
        except (TypeError, ValueError, AttributeError):
            pass
        for location in locations:
            key = _active_route_url_key("GET", location)
            if key:
                verification_urls.add(key[1])

    # ZAP's context exclusion is URL-based, not method-based. Only exclude an
    # exact safe URL when all methods already recorded for it have receipts.
    excluded_urls = []
    for url, methods in observed_methods.items():
        safe = _safe_dast_seed_url(url, (target, extra_origin))
        verification_key = _active_route_url_key("GET", safe) if safe else None
        if (not safe or (verification_key and verification_key[1] in verification_urls)
                or not methods or "UNKNOWN" in methods
                or any(not was_attempted(method, safe) for method in methods)):
            continue
        if not is_executable_dast_url(safe):
            metadata["_blocked_exclusion_urls"] = True
            continue
        excluded_urls.append(safe)
    metadata["excluded_urls"] = sorted(set(excluded_urls))

    if scan_preset == "deep":
        deep_selected, seen_urls = [], set()
        for record, url, key in sorted(candidates, key=lambda item: (
                0 if item[2][1] in verification_urls else 1, item[0].path)):
            if url not in seen_urls:
                deep_selected.append((record, url, key))
                seen_urls.add(url)
        metadata["verification_priority_total"] = sum(
            1 for _record, _url, key in deep_selected if key[1] in verification_urls
        )
        metadata["planned"] = [{
            "method": "GET", "url": key[1], "path": urlsplit(key[1]).path,
            "route_id": _active_route_private_id("GET", _url),
            "origin_scope": record.origin_scope,
            "reason": "verify_after_fix" if key[1] in verification_urls else "full_scope",
        } for record, _url, key in deep_selected]
        metadata["planned_total"] = len(metadata["planned"])
        metadata["_verification_urls"] = [url for _record, url, key in deep_selected if key[1] in verification_urls]
        return {"urls": [url for _record, url, _key in deep_selected], "metadata": metadata}

    def priority(item):
        record, url, key = item
        # Repair verification first, then routes without an Active receipt.
        return (
            0 if key[1] in verification_urls else 1,
            0 if not was_attempted("GET", url) else 1,
            0 if ((record.source_code or record.source_openapi) and not record.observed_by_zap) else 1,
            record.path,
        )

    selected, seen_urls = [], set()
    for record, url, key in sorted(candidates, key=priority):
        # Keep a previous route only when it has to verify a pending repair.
        if was_attempted("GET", url) and key[1] not in verification_urls:
            continue
        if url not in seen_urls:
            selected.append((record, url, key))
            seen_urls.add(url)

    metadata["verification_priority_total"] = sum(
        1 for _record, _url, key in selected if key[1] in verification_urls
    )
    metadata["planned"] = [{
        "method": "GET", "url": key[1], "path": urlsplit(key[1]).path,
        "route_id": _active_route_private_id("GET", url),
        "origin_scope": record.origin_scope,
        "reason": "verify_after_fix" if key[1] in verification_urls else "not_attempted_before",
    } for record, url, key in selected]
    metadata["planned_total"] = len(metadata["planned"])
    metadata["_verification_urls"] = [url for _record, url, key in selected if key[1] in verification_urls]
    selected_keys = {key for _record, _url, key in selected}
    metadata["deferred"] = [
        {"method": "GET", "url": key[1]}
        for _record, _url, key in sorted(candidates, key=priority)
        if key not in attempted and key not in selected_keys
    ]
    # The crawler may discover routes even when there is no selected batch.
    if not selected and not attempted and not candidates:
        metadata["mode"] = "no_new_eligible_routes"
        return {"urls": [], "metadata": metadata}
    if not selected:
        metadata["mode"] = "no_new_eligible_routes"
    return {"urls": [url for _record, url, _key in selected], "metadata": metadata}


def _reject_dast_candidate_url(source, field, reason, *, code):
    logging.getLogger(__name__).warning(
        "DAST URL rejected: source=%s field=%s reason=%s code=%s", source, field, reason, code,
    )
    raise DastUrlValidationError("Danh sách dẫn đường có URL không hợp lệ. Chưa kiểm thử chủ động.", code=code)


def _require_dast_execution_url(url, label, *, configured=True, code="invalid_candidate_url"):
    if is_executable_dast_url(url) and (not configured or is_dast_url_in_scope(url, url)):
        return
    reason = "redacted" if isinstance(url, str) and has_dast_execution_placeholder(url) else "invalid"
    if not configured:
        _reject_dast_candidate_url("candidate", label, reason, code=code)
    logging.getLogger(__name__).warning(
        "DAST URL rejected: source=configuration field=%s reason=%s", label, reason,
    )
    if not url:
        raise DastUrlValidationError(f"{label} chưa được cấu hình.")
    raise DastUrlValidationError(f"{label} không hợp lệ. Kiểm tra cấu hình DAST.")


def _require_dast_exclusion_url(url, targets):
    label = "URL loại trừ"
    code = "invalid_exclusion_url"
    _require_dast_execution_url(url, label, configured=False, code=code)
    if not _in_any_dast_scope(url, targets):
        _reject_dast_candidate_url("candidate", label, "outside_scope", code=code)
    safe = _safe_dast_seed_url(url, targets)
    if not safe:
        _reject_dast_candidate_url("candidate", label, "unusable_path", code=code)
    return safe


def _validate_dast_scan_inputs(profile, target, extra, api_definition, auth):
    if baseline_auth_blocked(profile, auth):
        raise ScannerError(BASELINE_PUBLIC_ONLY)
    _require_dast_execution_url(target, "Target DAST")
    for url, label in ((extra, "Origin bổ sung"), (api_definition, "URL tài liệu API"),
                       ((auth or {}).get("login_url"), "URL đăng nhập"),
                       ((auth or {}).get("verify_url"), "URL kiểm tra đăng nhập")):
        if url:
            _require_dast_execution_url(url, label)
    if profile != "baseline":
        return
    for url in (target, extra, api_definition):
        if url and not is_baseline_navigation(url):
            raise DastUrlValidationError("Baseline yêu cầu URL khám phá và kiểm tra phiên là đường dẫn đọc, không có tham số truy vấn hoặc dấu hiệu thao tác.")


def run_dast_preflight(target_url, api_definition_url=None, auth=None, extra_origin=None, *, profile=None):
    """Check explicitly supplied URLs only; do not guess paths or follow redirects."""
    _validate_dast_scan_inputs(profile, target_url, extra_origin, api_definition_url, auth)
    ensure_docker_available()
    urls = {"target": validate_dast_target(target_url)}
    extra = validate_dast_extra_origin(extra_origin)
    if extra:
        urls["extra_origin"] = extra
    if api_definition_url:
        urls["openapi"] = validate_dast_target(api_definition_url)
        if not _is_dast_url_in_scope(urls["openapi"], urls["target"]):
            raise DastUrlValidationError("URL OpenAPI phải nằm trong phạm vi target DAST.")
    if auth and auth.get("login_url"):
        urls["login"] = validate_dast_target(auth["login_url"])
        if not _is_dast_url_in_scope(urls["login"], urls["target"]) and not (
                extra and auth.get('mode') in {'api_jwt', 'oauth2_password'} and _is_dast_url_in_scope(urls['login'], extra)):
            raise DastUrlValidationError("Login URL phải nằm trong phạm vi Target DAST.")
    if extra and auth and auth.get("mode") not in {"browser", "api_jwt", "oauth2_password"}:
        raise ScannerError("Origin bổ sung hiện chỉ hỗ trợ luồng tự động không đăng nhập hoặc đăng nhập trình duyệt.")
    if auth and auth.get("verify_url"):
        verify_url = validate_dast_target(auth["verify_url"])
        if not _in_any_dast_scope(verify_url, (urls["target"], extra)):
            raise DastUrlValidationError("URL kiểm tra đăng nhập phải cùng phạm vi target DAST.")
        urls["auth_check"] = verify_url
    if extra and auth and auth.get('mode') in {'api_jwt', 'oauth2_password'}:
        if not urls.get('login') or not urls.get('auth_check') or not all(
                _is_dast_url_in_scope(urls[key], extra) for key in ('login', 'auth_check')):
            raise DastUrlValidationError('Login URL và URL kiểm tra API phải cùng origin backend bổ sung.')
        if str(auth.get('header_name') or '').lower() != 'authorization':
            raise ScannerError('API JWT hai origin chỉ hỗ trợ Authorization header.')
        if auth.get('header_prefix') != 'Bearer ':
            raise ScannerError('API JWT hai origin chỉ hỗ trợ Bearer token.')
    try:
        checks = probe_docker_urls(urls)
        _bounded_job_wait(45)
    except ScanStopUnconfirmed:
        raise
    except subprocess.TimeoutExpired as error:
        raise ScannerError("Bước kiểm tra kết nối Docker/ZAP hết thời gian; kiểm tra Docker và thử lại.") from error
    except (RuntimeError, OSError) as error:
        raise ScannerError("Không thể kiểm tra kết nối trong Docker/ZAP. Kiểm tra ứng dụng và mạng Docker.") from error
    # Reaching the login page does not prove authentication.
    auth_check_parts = urlsplit(urls.get("auth_check", ""))
    auth_check_snapshot = (urlunsplit((auth_check_parts.scheme, auth_check_parts.netloc,
                                      auth_check_parts.path, "", "")) if urls.get("auth_check") else None)
    result = {"checks": checks, "auth_status": "unverified" if auth else "not_configured",
              "auth_mode": auth.get("mode") if auth else "none",
              "auth_verify_url": auth_check_snapshot}
    check = checks.get("auth_check", {})
    status = check.get("http_status")
    protected_redirect = (status in (301, 302, 303, 307, 308) and check.get("redirect_to_login") is True
                          and not (extra and auth and auth.get('mode') in {'api_jwt', 'oauth2_password'}))
    if (auth and check.get("reachable") is True and not check.get("host_origin_restricted")
            and (status in (401, 403) or protected_redirect)):
        login = checks.get("login", {})
        if checks["target"].get("reachable") and login.get("reachable"):
            verifier = {"browser": _verify_browser_login, "form": _verify_form_login,
                        "api_jwt": _verify_api_login,
                        "oauth2_password": _verify_api_login}.get(auth.get("mode"))
            verify_auth = dict(auth, extra_origin=extra)
            verification = verifier(urls["target"], urls["login"], urls["auth_check"], verify_auth) if verifier else False
            verified = verification is True
            if isinstance(verification, dict):
                verified = (verification.get("verified") is True and verification.get("reason") == "verified"
                            and verification.get("http_status") == 200)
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
        elif check.get("host_origin_restricted"):
            reason = "anonymous_host_restricted"
        elif isinstance(status, int) and 200 <= status < 300:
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
    if extra_origin and auth and auth.get('mode') in {'api_jwt', 'oauth2_password'}:
        return None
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
    return rf"(?i:^(?![^?#]*(?:\.\.|%2e|%2f|%5c|%25|\\)){re.escape(origin_and_path)}(?:/.*|\?.*)?$)"


def _is_dast_url_in_scope(url: str, target_url: str) -> bool:
    """Defence-in-depth filter for Web findings returned by ZAP reports."""
    return is_dast_url_in_scope(url, target_url)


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


def _get_api_auth_header(auth: dict, *, require_bearer_type=False) -> tuple[str, str]:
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
    request_kwargs = {"timeout": _bounded_job_wait(20), "allow_redirects": False}
    if mode == "oauth2_password":
        request_kwargs["data"] = {"grant_type": "password", **credentials}
        request_kwargs["headers"] = {"Accept": "application/json"}
    else:
        request_kwargs["json"] = credentials
    try:
        response = requests.post(auth["login_url"], **request_kwargs)
        _bounded_job_wait(20)
    except requests.Timeout as error:
        _bounded_job_wait(20)
        raise TimeoutError("Hết thời gian chờ phản hồi đăng nhập.") from error
    except requests.RequestException as error:
        raise ScannerError("Không kết nối được Login API; kiểm tra URL, ứng dụng đích và mạng") from error
    if response.status_code in {401, 403}:
        raise ScannerError(
            f"Login API từ chối test account (HTTP {response.status_code}); "
            "hãy kiểm tra hoặc tạo lại email/mật khẩu test account"
        )
    if 300 <= response.status_code < 400:
        raise ScannerError("Login API chuyển hướng; không gửi lại thông tin đăng nhập đến địa chỉ khác.")
    try:
        response.raise_for_status()
    except requests.RequestException as error:
        raise ScannerError(f"Login API trả lỗi HTTP {response.status_code}; kiểm tra endpoint hoặc payload") from error
    try:
        payload = response.json()
    except ValueError as error:
        raise ScannerError("Login API không trả JSON; kiểm tra lại API endpoint thay vì URL trang đăng nhập") from error
    if require_bearer_type and (not isinstance(payload, dict) or
                                str(payload.get('token_type') or '').lower() != 'bearer'):
        raise ScannerError('Login API không xác nhận loại token Bearer.')
    token = _json_value_at_path(payload, auth["token_path"])
    if any(ord(char) < 32 or ord(char) == 127 for char in token):
        raise ScannerError('Token từ API login chứa ký tự điều khiển không hợp lệ.')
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
    value = redact_csrf_text(value)
    value = re.sub(r"eyJ[a-zA-Z0-9_-]+(?:\.[a-zA-Z0-9_-]+){2}", "[REDACTED_JWT]", value)
    # Never retain tokens, cookies, or header values.
    value = re.sub(r"(?im)^(\s*(?:authorization|proxy-authorization|cookie|set-cookie|x-api-key)\s*:)\s*[^\r\n]*",
                   r"\1 [REDACTED]", value)
    value = re.sub(r"(?i)([?&](?:token|access_token|refresh_token|api_key|apikey|password)=)[^&\s\"'<>]*",
                   r"\1[REDACTED]", value)
    value = re.sub(r'(?i)("(?:token|access_?token|refresh_?token|password|api_?key)"\s*:\s*")'
                   r'(?:[^"\\]|\\.)*(")', r'\1[REDACTED]\2', value)
    return value


def _dast_failure_excerpt(value: str) -> str:
    """Keep a short, useful ZAP cause without persisting an unfiltered log."""
    lines = [" ".join(line.split()) for line in str(value or "").splitlines()]
    candidates = []
    for line in lines:
        if not line:
            continue
        if re.search(r"\[fatal error\]|\bexit(?:ed)?(?:\s+with)?\s+code\s+\d+\b", line, re.I):
            candidates.append(line)
        elif re.search(r"\bjob\s+\S+\s+(?:error|failed)\b|\b(?:error|exception|failed)\s*:", line, re.I):
            candidates.append(line)
    if not candidates:
        return ""
    excerpt = " | ".join(dict.fromkeys(candidates[-3:]))
    excerpt = _redact_scan_diagnostic(excerpt)
    excerpt = re.sub(
        r"(?i)\b(?:authorization|proxy-authorization|cookie|set-cookie|x-api-key)\s*:\s*[^|]+",
        "[sensitive header omitted]",
        excerpt,
    )
    excerpt = re.sub(r"\b[A-Za-z]:\\(?:[^\\\s:]+\\)*[^\\\s:]*", "[đường dẫn]", excerpt)
    return excerpt[:360].rstrip()


_ROUTE_PREPARATION_FAILURE = "SentriAI không xử lý được dữ liệu đường dẫn khi chuẩn bị lượt quét. ZAP chưa khởi chạy."
_GENERIC_DAST_FAILURE = "ZAP không hoàn tất — chạy Kiểm tra sẵn sàng DAST để phân loại Docker, target, đăng nhập hoặc OpenAPI trước khi quét lại."


def dast_failure_notice(run) -> str:
    """Only use persisted facts for older runs whose original exception was lost."""
    if run.scan_scope != "dast" or run.status != "failed":
        return ""
    if run.error_message == _ROUTE_PREPARATION_FAILURE:
        return _ROUTE_PREPARATION_FAILURE
    if (run.task_end_reason == "execution_error" and run.error_message in (None, "", _GENERIC_DAST_FAILURE)
            and not run.dast_preflight_json and not run.dast_discovery_json and not run.tool_runs):
        return "Chưa có bản ghi chạy ZAP. Lượt này không lưu nguyên nhân chi tiết."
    return ""


def summarize_dast_failure(error) -> str:
    """Classify a DAST failure and retain only a bounded, redacted cause."""
    detail = _redact_scan_diagnostic(str(error or ""))
    if isinstance(error, ScanStopUnconfirmed) or detail.startswith((
            "Chưa xác nhận được công cụ đã dừng", "Không xác nhận được đã dừng công cụ")):
        return "Chưa xác nhận được công cụ đã dừng. Hãy kiểm tra Docker trước khi quét lại."
    if detail.removeprefix("zap: ") in {
        _ROUTE_PREPARATION_FAILURE, _GENERIC_DAST_FAILURE,
        "Công cụ hết thời gian chờ.", "Công cụ hết thời gian chờ. Chỉ giữ kết quả đã nhận.",
        "Báo cáo công cụ không hợp lệ hoặc chưa ghi xong.", "Không thể đưa DAST vào worker.",
        "Đã dừng trong bước kiểm tra điều kiện quét.", "Đã đạt mốc dừng trước khi chạy công cụ.",
        "Đã đạt mốc dừng tác vụ. Chỉ giữ kết quả đã nhận.", "Đã dừng khi đang chờ; các công cụ chưa chạy.",
        "Scan bị dừng vì ứng dụng SentriAI đã được khởi động lại.",
        "Đã hủy khi đang chờ; không có kết quả được lưu.", "Đã hủy theo yêu cầu; kết quả của lượt này không được lưu.",
        "Đã dừng; kết quả chỉ phản ánh những cảnh báo ZAP đã ghi nhận.",
        "Đã dừng trước khi công cụ xuất kết quả; không có dữ liệu tạm từ công cụ này.",
    }:
        return detail
    if isinstance(error, DastUrlValidationError):
        return detail
    normalized = " ".join(detail.casefold().split())
    excerpt = _dast_failure_excerpt(detail)

    def with_detail(summary):
        return f"{summary} Chi tiết: {excerpt}" if excerpt else summary

    if any(marker in normalized for marker in (
        "docker desktop", "docker engine", "docker daemon", "docker cli", "linux containers",
        "zap image", "image pull", "could not find docker",
    )):
        return with_detail("Docker chưa sẵn sàng — mở Docker Desktop ở Linux containers, kiểm tra ZAP image rồi bấm Kiểm tra sẵn sàng DAST.")
    if any(marker in normalized for marker in (
        "không lưu đủ bằng chứng kiểm tra phiên api", "jwt runtime receipt", "api runtime verification",
    )):
        return with_detail("ZAP không xác minh được phiên JWT trong chính lượt quét: thiếu request/response hợp lệ trước hoặc sau Active. Lượt này được giữ là thất bại; cần kiểm tra HAR xác thực và cấu hình ZAP.")
    if any(marker in normalized for marker in (
        "chưa xác minh được đăng nhập", "login failed", "authentication failed",
        "auth_check failed", "token json invalid", "url kiểm tra không hợp lệ",
    )):
        return with_detail("Chưa xác minh được đăng nhập/URL kiểm tra — kiểm tra Login URL, URL GET bảo vệ và test account rồi chạy Kiểm tra sẵn sàng DAST.")
    if ("unsupported_version" in normalized or
            re.search(r"(?:unsupported|invalid|failed|error).{0,50}(?:openapi|swagger)|"
                      r"(?:openapi|swagger).{0,50}(?:unsupported|invalid|failed|error|not found)", normalized)):
        return with_detail("OpenAPI không hợp lệ hoặc chưa hỗ trợ — dùng JSON Swagger 2.0 hoặc OpenAPI 3.0.x/3.1.x trong cùng phạm vi target.")
    if any(marker in normalized for marker in (
        "timeout", "timed out", "hết thời gian", "time limit",
    )):
        return with_detail("ZAP hết thời gian hoặc target phản hồi quá chậm — giảm phạm vi/chọn chế độ ngắn hơn, hoặc kiểm tra lại ứng dụng.")
    if any(marker in normalized for marker in (
        "stopped", "cancelled", "cancelling", "đã dừng theo yêu cầu", "đã hủy theo yêu cầu",
    )):
        return with_detail("Lượt ZAP đã bị dừng hoặc hủy — kết quả chỉ phản ánh phần đã hoàn tất; hãy quét lại nếu cần kết quả đầy đủ.")
    if any(marker in normalized for marker in (
        "automation", "client spider", "ajax spider", "json report", "report.json", "doctype", "xml",
    )):
        return with_detail("ZAP Client Spider/Automation không hoàn tất — xem lại Target trả HTTP 200, cấu hình crawler và ZAP image rồi kiểm tra sẵn sàng lại.")
    if any(marker in normalized for marker in (
        "không kết nối", "connection refused", "error accessing url", "status code returned",
        "name or service not known", "no route to host",
    )):
        return with_detail("Docker/ZAP không kết nối được target — kiểm tra ứng dụng đang chạy, đúng cổng/URL và dùng Kiểm tra sẵn sàng DAST từ Docker.")
    return with_detail(_GENERIC_DAST_FAILURE)


def _redact_dast_payload(value, secrets):
    """Redact string values before JSON encoding, without corrupting JSON."""
    if isinstance(value, dict):
        sensitive_keys = {"authorization", "proxy-authorization", "cookie", "set-cookie",
                          "x-api-key", "access_token", "accesstoken", "refresh_token",
                          "refreshtoken", "token", "api_key", "apikey", "password", "passwd"}
        pair = csrf_pair_field(value)
        return {key: ("[REDACTED]" if str(key).lower() in sensitive_keys or csrf_value(key, item, pair) else
                      _redact_dast_payload(item, secrets)) for key, item in value.items()}
    if isinstance(value, list):
        return [_redact_dast_payload(item, secrets) for item in value]
    if isinstance(value, str):
        value = _redact_scan_diagnostic(value)
        for secret in secrets:
            if secret:
                value = value.replace(secret, "[REDACTED]")
    return value


def _dast_auth_secret_values(auth, header_value=None):
    auth = auth or {}
    prefix = auth.get('header_prefix') or ''
    token = (header_value[len(prefix):] if header_value and prefix and header_value.startswith(prefix)
             else header_value)
    return tuple(value for value in (auth.get('username'), auth.get('password'), header_value, token) if value)


DAST_ACTIVE_PRESETS = {
    # Budgets bound scan phases, not total wall time.
    "demo": {"spider_minutes": 1, "active_minutes": 1, "ajax": False},
    "fast": {"spider_minutes": 1, "active_minutes": 2, "ajax": False},
    "balanced": {"spider_minutes": 1, "active_minutes": 4, "ajax": False},
    "advanced": {"spider_minutes": 3, "active_minutes": 8, "ajax": True},
    "deep": {"spider_minutes": 5, "active_minutes": 20, "ajax": True},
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
            # Configure the marker at framework level as well as on the
            # Active job. Older ZAP images otherwise omit it from HAR exports.
            {"type": "activeScan-config", "parameters": {"injectPluginIdInHeader": True}},
            {"type": "activeScan", "parameters": {"context": "SentriAI", "url": target,
                                                       "maxRuleDurationInMins": 1,
                                                       "maxScanDurationInMins": active_minutes,
                                                       "defaultStrength": "Medium",
                                                       "defaultThreshold": "Medium",
                                                       # This marker lets the post-Active HAR prove
                                                       # that ZAP sent an Active request for a route.
                                                       "injectPluginIdInHeader": True}},
            {"type": "export", "parameters": {"context": "SentriAI", "type": "har",
                                                 "source": "all", "fileName": "/zap/wrk/active-messages.har"}},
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


def _configure_incremental_active_scope(plan, active_route_urls, active_mode, *, discover_new=False,
                                        excluded_urls=None):
    """Restrict short Active scans to a bounded, evidence-driven route batch.

    Discovery remains in the original ``SentriAI`` context.  A second context
    is used only by Active Scan, so crawling continues to find new URLs while
    the short budget is not spent replaying routes already attempted.  The
    second context copies authentication metadata but never credentials.
    """
    active_job = next((job for job in plan.get("jobs", []) if job.get("type") == "activeScan"), None)
    if active_job is None or active_mode in {"full_scope", "initial_full_scope"}:
        return
    if active_mode == "no_new_eligible_routes" or not active_route_urls:
        plan["jobs"] = [job for job in plan["jobs"]
                        if job.get("type") not in {"activeScan", "activeScan-config"}]
        # An after-Active HAR would be a misleading empty receipt here.
        plan["jobs"] = [job for job in plan["jobs"]
                        if not (job.get("type") == "export" and
                                job.get("parameters", {}).get("fileName") == "/zap/wrk/active-messages.har")]
        return

    discovery_context = plan["env"]["contexts"][0]
    include_paths = []
    for url in active_route_urls:
        if not isinstance(url, str):
            continue
        # Stored route URLs are query-free. Accepting a query in the context
        # lets ZAP use the node it discovered without persisting the query.
        include_paths.append(r"^" + re.escape(url) + r"(?:[?#].*)?$")
    if not include_paths:
        return
    active_context = {
        "name": "SentriAI Active",
        "urls": list(discovery_context.get("urls", [])[:1]),
        "includePaths": include_paths,
        "excludePaths": list(discovery_context.get("excludePaths", [])) + [
            r"^(?!(?:" + "|".join(include_paths) + r")).*"
        ],
    }
    for key in ("authentication", "sessionManagement", "users"):
        if key in discovery_context:
            # JSON values make a safe, dependency-free deep copy.
            active_context[key] = json.loads(json.dumps(discovery_context[key]))
    plan["env"]["contexts"].append(active_context)
    active_job["parameters"]["context"] = "SentriAI Active"
    active_job["parameters"].pop("url", None)
    after_active = next((job for job in plan["jobs"]
                         if job.get("type") == "export" and
                         job.get("parameters", {}).get("fileName") == "/zap/wrk/active-messages.har"), None)
    if after_active:
        # The focused context is added only after discovery. ZAP history keeps
        # those messages in the original broad context, therefore exporting
        # from the focused context can produce an empty HAR despite Active
        # requests having run. Export the original context and later retain
        # only messages carrying ZAP's injected scan marker.
        after_active["parameters"]["context"] = discovery_context.get("name", "SentriAI")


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


def _restrict_api_credentials_to_verify_origin(plan, target, extra_origin, verify_url):
    if not extra_origin or not _is_dast_url_in_scope(verify_url, extra_origin):
        raise ScannerError('URL kiểm tra API phải thuộc backend bổ sung.')
    parts = urlsplit(verify_url)
    allowed = _dast_scope_regex(urlunsplit((parts.scheme, parts.netloc, '', '', '')))
    plan['jobs'].insert(0, {'type': 'replacer', 'rules': [
        {'description': 'SentriAI strip ' + name + ' outside backend', 'url': f'^(?!{allowed}).*',
         'matchType': 'req_header', 'matchString': name, 'matchRegex': False, 'replacementString': ''}
        for name in ('Authorization', 'Cookie')]})


def _prioritize_active_verification(plan, urls, active_minutes):
    """Reserve the first Active minute for explicitly pending repair checks."""
    active = next((job for job in plan.get("jobs", []) if job.get("type") == "activeScan"), None)
    if not active or not urls or active_minutes < 1:
        return
    active_context = next((ctx for ctx in plan["env"].get("contexts", [])
                           if ctx.get("name") == active.get("parameters", {}).get("context")), None)
    if not active_context:
        return
    priority_context = json.loads(json.dumps(active_context))
    priority_context["name"] = "SentriAI Verification"
    priority_context["includePaths"] = [r"^" + re.escape(url) + r"(?:[?#].*)?$" for url in urls]
    plan["env"]["contexts"].append(priority_context)
    priority_job = json.loads(json.dumps(active))
    priority_job["parameters"]["context"] = "SentriAI Verification"
    priority_job["parameters"].pop("url", None)
    priority_job["parameters"]["maxScanDurationInMins"] = 1
    index = plan["jobs"].index(active)
    if active_minutes == 1:
        plan["jobs"][index] = priority_job
    else:
        active["parameters"]["maxScanDurationInMins"] = active_minutes - 1
        plan["jobs"].insert(index, priority_job)


def _ensure_zap_ajax_spider(image):
    """Fail closed: ZAP otherwise silently substitutes Client Spider for AJAX."""
    try:
        result = preparation_command(["docker", "run", "--rm", image, "zap.sh", "-cmd", "-addonlist"],
                                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=90)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise ScannerError("Không kiểm tra được add-on AJAX Spider của ZAP; đã dừng quét để tránh dùng crawler khác.") from error
    if result.returncode or not re.search(r"(?im)^.*\tspiderAjax\t", result.stdout):
        raise ScannerError("ZAP image chưa có AJAX Spider; đã dừng quét vì không thể bảo đảm cấu hình chỉ nhấp liên kết.")


def _write_auto_dast_plan(directory, target, spider_minutes, active_minutes, profile,
                          auth=None, openapi_document=None, client_hint=False, extra_origin=None,
                          seed_urls=None, guided_fast=False, active_route_urls=None,
                          active_mode="full_scope",
                          reuse_known_routes=False, api_only_hint=False,
                          discover_new=False, excluded_active_urls=None, priority_active_urls=None,
                          openapi_documents=None):
    """Write one bounded ZAP session with only the applicable discovery jobs."""
    _validate_dast_scan_inputs(profile, target, extra_origin, None, auth)
    documents = []
    if profile == "active":
        for url in excluded_active_urls or ():
            _require_dast_exclusion_url(url, (target, extra_origin))
        for urls in (seed_urls, active_route_urls, priority_active_urls):
            for url in urls or ():
                _require_dast_execution_url(url, "Đường dẫn trong kế hoạch ZAP", configured=False)
        candidates = list(openapi_documents or [])
        if openapi_document:
            candidates.insert(0, (target, openapi_document))
        for spec_target, document in candidates:
            _require_dast_execution_url(spec_target, "Origin tài liệu API", configured=False)
            if not _in_any_dast_scope(spec_target, (target, extra_origin)):
                continue
            if has_dast_execution_placeholder(document):
                logging.getLogger(__name__).warning("DAST API document rejected: reason=redacted")
                raise DastUrlValidationError("Tài liệu API có giá trị đã che. Chưa thực hiện kiểm thử chủ động.")
            safe_document = _safe_openapi_discovery_document(document)
            if safe_document:
                documents.append((spec_target, safe_document))
    else:
        seed_urls = [url for url in (seed_urls or ()) if is_baseline_navigation(url)]
        client_hint = False
    path = _write_client_spider_plan(directory, target, spider_minutes, active_minutes,
                                     auth.get("login_url") if auth and auth.get("mode") == "browser" else None,
                                     extra_origin)
    with open(path, encoding="utf-8") as handle:
        plan = json.load(handle)
    if auth and auth.get("mode") == "browser":
        _restrict_browser_authorization_to_verify_origin(plan, target, extra_origin, auth.get("verify_url"))
    if auth and auth.get("mode") == "form":
        _configure_form_plan(plan, auth["login_url"], auth)
        for job in plan["jobs"]:
            if job["type"] in {"spider", "spiderClient", "activeScan"}:
                job["parameters"]["user"] = "sentriai-test-user"
    # Select one crawler from static/runtime evidence. Running both by default
    # repeats discovery work without proving a broader application inventory.
    client = next(job for job in plan["jobs"] if job["type"] == "spiderClient")
    if auth and auth.get("mode") == "browser":
        pass
    elif client_hint:
        plan["jobs"] = [job for job in plan["jobs"] if job["type"] != "spider"]
    else:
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
        plan["env"]["contexts"][0]["excludePaths"].extend(BASELINE_EXCLUDE_PATHS)
        plan["jobs"] = [job for job in plan["jobs"]
                        if job["type"] not in {"activeScan", "activeScan-config"}
                        and job.get("parameters", {}).get("fileName") != "/zap/wrk/active-messages.har"]
        spider = next(job for job in plan["jobs"] if job["type"] == "spider")
        spider["parameters"].update(processForm=False, postForm=False, logoutAvoidance=True,
                                    parseComments=False, sendRefererHeader=False,
                                    acceptCookies=bool(auth and auth.get("mode") == "form"))
    imported_count = 0
    for spec_target, document in documents:
        filename = "openapi.json" if imported_count == 0 else f"openapi-{imported_count}.json"
        spec_path = os.path.join(directory, filename)
        with open(spec_path, "w", encoding="utf-8") as handle:
            json.dump(document, handle)
        export_index = next(i for i, job in enumerate(plan["jobs"]) if job["type"] == "export")
        plan["jobs"].insert(export_index, {"type": "openapi", "parameters": {
            "apiFile": f"/zap/wrk/{filename}", "targetUrl": spec_target.rstrip("/"),
            "context": "SentriAI"}})
        imported_count += 1
    if imported_count:
        if api_only_hint and not discover_new and not (auth and auth.get("mode") == "browser"):
            # The static analysis identified an API service and a valid
            # specification is available, so importing that specification is
            # the useful discovery source for this session.
            plan["jobs"] = [job for job in plan["jobs"]
                            if job["type"] not in {"spider", "spiderClient", "spiderAjax"}]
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
        selected_urls = active_route_urls if profile == 'active' and active_mode == "incremental" else seed_urls
        if profile == 'active' and active_mode == "no_new_eligible_routes":
            selected_urls = []
        seed_urls = list(dict.fromkeys(safe for value in (selected_urls or [])
                                       if (safe := _safe_dast_seed_url(value, (target, extra_origin)))))
        requestor = {"type": "requestor", "parameters": {},
                     "requests": [{"url": url, "method": "GET"} for url in seed_urls]}
        if seed_urls and auth and auth.get("mode") in {"form", "browser"}:
            requestor["parameters"]["user"] = "sentriai-test-user"
        if seed_urls:
            snapshot_name = '/zap/wrk/discovered-messages.har' if profile == 'active' else '/zap/wrk/discovered-urls.txt'
            seed_index = next((index + (1 if profile == 'active' else 0) for index, job in enumerate(plan["jobs"])
                               if job.get("type") == "export" and
                               job.get("parameters", {}).get("fileName") == snapshot_name), len(plan["jobs"]))
            plan["jobs"].insert(seed_index, requestor)
            if profile == 'active':
                plan['jobs'].insert(seed_index + 1, {'type': 'export', 'parameters': {
                    'context': 'SentriAI', 'type': 'har', 'source': 'all', 'fileName': '/zap/wrk/seed-messages.har'}})
    if guided_fast:
        # Guided Fast uses one crawler; wider presets use both.
        crawler_to_keep = "spiderClient" if client_hint else "spider"
        plan["jobs"] = [job for job in plan["jobs"]
                        if job["type"] != ("spider" if crawler_to_keep == "spiderClient" else "spiderClient")]
    if (reuse_known_routes and profile == "active" and
            not (auth and auth.get("mode") == "browser")):
        # A compatible completed DAST run already supplied the route batch.
        # Keep requestor seeds so this fresh ZAP session can observe the
        # selected paths, but do not repeat a broad crawler pass. Browser
        # authentication remains an exception because its session is created
        # by the browser crawler.
        plan["jobs"] = [job for job in plan["jobs"]
                        if job["type"] not in {"spider", "spiderClient", "spiderAjax"}]
    if profile == "active":
        _configure_incremental_active_scope(plan, active_route_urls, active_mode,
                                            discover_new=discover_new, excluded_urls=excluded_active_urls)
        _prioritize_active_verification(plan, priority_active_urls, active_minutes)
    baseline_form = profile == "baseline" and auth and auth.get("mode") == "form"
    if baseline_form:
        if extra_origin or not all(_is_dast_url_in_scope(auth[key], target) for key in ("login_url", "verify_url")):
            raise ScannerError("URL đăng nhập và kiểm tra phiên Form POST phải cùng phạm vi Target.")
        plan["env"]["parameters"]["failOnWarning"] = True
        verify_job = {"type": "requestor", "parameters": {"user": "sentriai-test-user"},
                      "requests": [{"url": auth["verify_url"], "method": "GET", "responseCode": 200}]}
        plan["jobs"].insert(0, verify_job)
        report_index = next(i for i, job in enumerate(plan["jobs"]) if job["type"] == "report")
        plan["jobs"].insert(report_index, verify_job)
    if auth and auth.get('mode') in {'api_jwt', 'oauth2_password'} and (extra_origin or profile == "baseline"):
        if not auth.get('verify_url') or not _is_dast_url_in_scope(auth['verify_url'], extra_origin or target):
            raise ScannerError('URL kiểm tra API phải cùng phạm vi nhận token.')
        plan['env']['parameters']['failOnWarning'] = True
        marker = uuid.uuid4().hex
        def verify_job(stage):
            return {'type': 'requestor', 'parameters': {}, 'requests': [
                {'name': 'sentriai-jwt-' + stage, 'url': auth['verify_url'], 'method': 'GET', 'responseCode': 200,
                 'headers': ['X-SentriAI-Auth-Check: ' + marker + '-' + stage]}]}
        plan['jobs'].insert(0, verify_job('before'))
        report_index = next((i for i, job in enumerate(plan['jobs']) if job.get('type') == 'report'), len(plan['jobs']))
        plan['jobs'].insert(report_index, verify_job('after'))
        plan['jobs'].insert(report_index + 1, {'type': 'export', 'parameters': {'context': 'SentriAI',
            'type': 'har', 'source': 'all', 'fileName': '/zap/wrk/auth-runtime.har'}})
        if extra_origin:
            _restrict_api_credentials_to_verify_origin(plan, target, extra_origin, auth['verify_url'])
    if profile == "baseline":
        # ZAP context matching can discard the query before applying excludePaths.
        # Spider session exclusions also see the original URL.
        script_file = "baseline-spider-policy.js"
        patterns = json.dumps(BASELINE_EXCLUDE_PATHS)
        with open(os.path.join(directory, script_file), "w", encoding="utf-8") as script:
            script.write('var session = Java.type("org.parosproxy.paros.model.Model").getSingleton().getSession();\n'
                         f'var patterns = {patterns};\n'
                         'for (var i = 0; i < patterns.length; i++) session.addExcludeFromSpiderRegex(patterns[i]);\n')
        name = "SentriAI Baseline Spider Policy"
        plan["env"]["parameters"]["failOnWarning"] = True
        plan["jobs"][0:0] = [
            {"type": "script", "parameters": {"action": "add", "type": "standalone",
             "engine": "ECMAScript : Graal.js", "name": name, "source": "/zap/wrk/" + script_file}},
            {"type": "script", "parameters": {"action": "run", "type": "standalone", "name": name}},
        ]
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(plan, handle, ensure_ascii=False, indent=2)
    return path


def _safe_openapi_discovery_document(document):
    """Import read-only operations; retain the full validated route list separately."""
    if not isinstance(document, dict) or not isinstance(document.get("paths"), dict):
        return None
    def strip_references(value):
        if isinstance(value, dict):
            return {key: strip_references(item) for key, item in value.items() if key != "$ref"}
        if isinstance(value, list):
            return [strip_references(item) for item in value]
        return value

    safe_document = strip_references(json.loads(json.dumps(document)))
    safe_paths = {}
    for path, operations in safe_document["paths"].items():
        if (not _safe_openapi_path(path) or _DAST_SEED_DANGEROUS_PATH.search(unquote(path))
                or any(marker in unquote(path) for marker in ('{', '}', '<', '>', '*'))
                or re.search(r'(?:^|/):[A-Za-z_]', unquote(path))
                or not isinstance(operations, dict) or not isinstance(operations.get("get"), dict)):
            continue
        safe_paths[path] = {key: value for key, value in operations.items() if key in {"get", "parameters"}}
    safe_document["paths"] = safe_paths
    return safe_document if safe_paths else None


def _confirm_code_seeds_from_openapi(candidates, scoped_specs, target, extra, auth, allowed=None):
    """Match exact paths only when a same-scope specification fixes the origin."""
    by_path = {}
    for scope, spec in scoped_specs:
        document = spec.get('document') if isinstance(spec, dict) else None
        if (not isinstance(document, dict) or not _in_any_dast_scope(scope, (target, extra))
                or document.get('basePath') not in (None, '', '/')
                or not _servers_in_scope(scope, document.get('servers'))):
            continue
        if urlsplit(scope).path.rstrip('/') and not document.get('servers'):
            continue
        for route in openapi_route_metadata(document):
            path = route.get('path')
            operations = document.get('paths', {}).get(path, {})
            operation = operations.get('get', {}) if isinstance(operations, dict) else {}
            if (route.get('method') != 'GET' or not isinstance(operation, dict)
                    or not _servers_in_scope(scope, operations.get('servers'))
                    or not _servers_in_scope(scope, operation.get('servers'))):
                continue
            url = _dast_seed_url_from_inventory_path(scope, path, (target, extra))
            if url:
                by_path.setdefault(path, set()).add(url)
    result = []
    for item in candidates:
        if item.get('method') != 'GET' or (item.get('auth_required') and not auth):
            continue
        matches = by_path.get(item.get('path'), set())
        if len(matches) != 1:
            continue
        url = next(iter(matches))
        item.update(eligible=True, origin_scope='target' if _is_dast_url_in_scope(url, target) else 'extra',
                    reason='Đường dẫn GET trùng tài liệu OpenAPI trong phạm vi.')
        if allowed is None or url in allowed:
            result.append(url)
    return list(dict.fromkeys(result))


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


def _jwt_runtime_receipt_ok(plan_path, har_path, verify_url, header_value):
    try:
        if not isinstance(header_value, str) or not header_value:
            return False
        with open(plan_path, encoding='utf-8') as stream:
            plan = json.load(stream)
        expected = {}
        for job in plan.get('jobs', []):
            if job.get('type') != 'requestor':
                continue
            for item in job.get('requests', []):
                name = item.get('name')
                if name not in {'sentriai-jwt-before', 'sentriai-jwt-after'}:
                    continue
                if item.get('url') != verify_url or item.get('responseCode') != 200:
                    return False
                values = [value.split(':', 1)[1].strip() for value in item.get('headers', [])
                          if isinstance(value, str) and value.lower().startswith('x-sentriai-auth-check:')]
                if len(values) != 1 or name in expected:
                    return False
                expected[name] = values[0]
        if len(expected) != 2 or len(set(expected.values())) != 2:
            return False
        observations = []
        for entry in iter_har_entries(har_path):
            request = entry.get('request') if isinstance(entry, dict) else None
            response = entry.get('response') if isinstance(entry, dict) else None
            if not isinstance(request, dict) or not isinstance(response, dict):
                continue
            if request.get('method') != 'GET' or request.get('url') != verify_url:
                continue
            headers = request.get('headers')
            if not isinstance(headers, list):
                continue
            markers = [str(header.get('value') or '') for header in headers if isinstance(header, dict)
                       and str(header.get('name') or '').lower() == 'x-sentriai-auth-check']
            authorization = [str(header.get('value') or '') for header in headers if isinstance(header, dict)
                             and str(header.get('name') or '').lower() == 'authorization']
            for name, marker in expected.items():
                if marker in markers:
                    sent_expected_token = len(authorization) == 1 and hmac.compare_digest(authorization[0], header_value)
                    observations.append((name, response.get('status'), sent_expected_token))
        # ZAP can preserve the unique pre-check marker when the same GET is
        # replayed by discovery. Accept repeated evidence only when every
        # matching observation still returns 200 with the exact scan token.
        if not observations or any(status != 200 or not token_ok for _name, status, token_ok in observations):
            return False
        before_positions = [index for index, (name, _status, _token_ok) in enumerate(observations)
                            if name == 'sentriai-jwt-before']
        after_positions = [index for index, (name, _status, _token_ok) in enumerate(observations)
                           if name == 'sentriai-jwt-after']
        return bool(before_positions and after_positions and
                    any(after_index > before_index for before_index in before_positions
                        for after_index in after_positions))
    except (OSError, ValueError, TypeError, AttributeError, KeyError):
        return False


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
            result = preparation_command(["docker", "run", "--rm", "-e", "SENTRIAI_DAST_USERNAME",
                                     "-e", "SENTRIAI_DAST_PASSWORD", "-v", f"{directory}:/zap/wrk:rw",
                                     image, "zap.sh", "-cmd", "-autorun", "/zap/wrk/automation-plan.json"],
                                    env=env, capture_output=True, text=True, encoding="utf-8",
                                    errors="replace", timeout=120)
            return _browser_auth_diagnostic(result, verify_url)
    except ScanStopUnconfirmed:
        raise
    except subprocess.TimeoutExpired:
        if _job_lifetime.get() is not None:
            raise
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
            result = preparation_command(["docker", "run", "--rm", "-e", "SENTRIAI_DAST_USERNAME",
                "-e", "SENTRIAI_DAST_PASSWORD", "-v", f"{directory}:/zap/wrk:rw", image,
                "zap.sh", "-cmd", "-autorun", "/zap/wrk/automation-plan.json"],
                env=env, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120)
            return _browser_auth_diagnostic(result, verify_url)
    except ScanStopUnconfirmed:
        raise
    except (subprocess.TimeoutExpired, TimeoutError):
        if _job_lifetime.get() is not None:
            raise
        return {"verified": False, "reason": "zap_timeout"}
    except (ScannerError, OSError, KeyError, ValueError):
        return {"verified": False, "reason": "verification_unavailable"}


def _verify_api_login(target, login_url, verify_url, auth):
    """Compare against anonymous access using the same scoped ZAP header as scanning."""
    try:
        header_name, header_value = (_get_api_auth_header(auth, require_bearer_type=True)
                                     if auth.get('mode') == 'oauth2_password' and auth.get('extra_origin')
                                     else _get_api_auth_header(auth))
        with tempfile.TemporaryDirectory(prefix="secpipe_zap_api_check_") as directory:
            extra = auth.get('extra_origin')
            verify_origin = extra if extra and auth.get('mode') in {'api_jwt', 'oauth2_password'} else target
            _write_zap_replacer_config(directory, header_name, header_value, verify_origin)
            path = _write_client_spider_plan(directory, target, 1, 2, extra_origin=extra)
            with open(path, encoding="utf-8") as handle:
                plan = json.load(handle)
            plan["env"]["parameters"]["failOnWarning"] = True
            plan["jobs"] = [{"type": "requestor", "parameters": {}, "requests": [
                {"url": verify_url, "method": "GET", "responseCode": 200}]}]
            if extra and auth.get('mode') in {'api_jwt', 'oauth2_password'}:
                _restrict_api_credentials_to_verify_origin(plan, target, extra, verify_url)
            with open(path, "w", encoding="utf-8") as handle:
                json.dump(plan, handle)
            image = zap_docker_image()
            result = preparation_command(["docker", "run", "--rm", "-v", f"{directory}:/zap/wrk:rw",
                image, "zap.sh", "-cmd", "-autorun", "/zap/wrk/automation-plan.json",
                "-configfile", "/zap/wrk/auth-replacer.properties"], capture_output=True, text=True,
                encoding="utf-8", errors="replace", timeout=120)
            return _browser_auth_diagnostic(result, verify_url)
    except ScanStopUnconfirmed:
        raise
    except (subprocess.TimeoutExpired, TimeoutError):
        if _job_lifetime.get() is not None:
            raise
        return {"verified": False, "reason": "zap_timeout"}
    except (ScannerError, OSError, KeyError, ValueError):
        return {"verified": False, "reason": "verification_unavailable"}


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


def _zap_active_diagnostics(output, returncode):
    """Retain only structured Automation Framework facts from process output."""
    lines = [line.strip() for line in output.splitlines()]
    return {
        "exit_code": returncode,
        "jobs_started": lines.count("Job activeScan started"),
        "jobs_terminated": lines.count("Job activeScan terminated"),
        "jobs_finished": sum(bool(re.fullmatch(r"Job activeScan finished, time taken:\s*\d+:\d{2}:\d{2}", line))
                             for line in lines),
    }


def _probe_scoped_openapi_sources(target, extra_origin=None, explicit_url=None):
    """Probe only the target and an explicitly authorized extra origin."""
    found = []
    for scope in dict.fromkeys(value for value in (target, extra_origin) if value):
        spec = probe_openapi_spec(scope, explicit_url if scope == target else None)
        if not isinstance(spec, dict):
            continue
        if spec.get("url") and not _is_dast_url_in_scope(spec["url"], scope):
            continue
        found.append((scope, spec))
    return found


def _zap_openapi_import_summary(output, expected_jobs=1):
    """Read only fixed ZAP job markers; unknown is not successful import."""
    completed = re.findall(r"(?m)^Job openapi finished, time taken:\s*\d+:\d{2}:\d{2}\s*$", output)
    counts = re.findall(r"(?m)^Job openapi added (\d{1,8}) URLs?\s*$", output)
    return {"job_finished": len(completed) >= expected_jobs,
            "reported_url_count": sum(map(int, counts)) if len(counts) >= expected_jobs else None}


def _read_discovered_urls(path: str, target: str, limit: int | None = None, extra_origin: str | None = None) -> dict | None:
    """Read scoped ZAP URL export, stripping query/fragment and user info.

    These are observed HTTP URLs, not a full client-side route or coverage map.
    A missing export is unknown, not zero. Do not persist query secrets.
    """
    if not os.path.isfile(path):
        return None
    urls = set()
    raw_count = accepted_count = outside_or_invalid = credentials_excluded = 0
    with open(path, encoding="utf-8", errors="replace") as source:
        for line in source:
            value = line.strip()
            if not value:
                continue
            raw_count += 1
            try:
                parts = urlsplit(value)
                if parts.username or parts.password:
                    credentials_excluded += 1
                    continue
                in_scope = _in_any_dast_scope(value, (target, extra_origin))
            except ValueError:
                in_scope = False
            if not in_scope:
                outside_or_invalid += 1
                continue
            accepted_count += 1
            urls.add(urlunsplit((parts.scheme, parts.netloc, parts.path, "", "")))
    origins = []
    for scope in (target, extra_origin):
        if not scope:
            continue
        parts = urlsplit(scope)
        origin = urlunsplit((parts.scheme, parts.netloc, "", "", ""))
        if not any(item["origin"] == origin for item in origins):
            origins.append({"origin": origin, "url_count": sum(_is_dast_url_in_scope(url, origin) for url in urls)})
    ordered_urls = sorted(urls)
    displayed_urls = ordered_urls[:limit]
    grouped = {}
    for index, url in enumerate(displayed_urls):
        key = _active_route_url_key('GET', url)
        if key:
            grouped.setdefault(key[1], []).append(index)
    all_groups = {_active_route_url_key('GET', url) for url in ordered_urls}
    all_groups.discard(None)
    from dast.dast_coverage import _safe_comparison_display_url
    return {"urls": displayed_urls, "total": len(urls),
            "origins": origins,
            "url_groups": [{"group": _safe_comparison_display_url(key), "indices": indices}
                           for key, indices in grouped.items()],
            "truncated": limit is not None and len(urls) > limit, "source": "zap_http_before_active",
            "url_processing": {"raw_entries": raw_count, "accepted_entries": accepted_count,
                               "unique_urls": len(urls), "duplicate_entries": accepted_count - len(urls),
                               "display_groups": len(all_groups),
                               "excluded_outside_or_invalid": outside_or_invalid,
                               "excluded_credentials": credentials_excluded}}


def _read_discovered_requests(path: str, target: str, extra_origin: str | None = None,
                              limit: int | None = None, max_bytes: int | None = None, *, collect_proof=None) -> dict | None:
    """Summarize observed HAR requests without retaining headers, query or bodies.

    A request seen during discovery is not proof of authenticated or active
    scanning. Bound processing and redact likely identifiers in path segments.
    """
    try:
        if not os.path.isfile(path) or (max_bytes is not None and os.path.getsize(path) > max_bytes):
            return None
        requests_seen = {}
        for entry in iter_har_entries(path):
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
            statuses = requests_seen.setdefault((method, clean), set())
            response = entry.get("response", {}) if isinstance(entry, dict) else {}
            status = response.get("status") if isinstance(response, dict) else None
            if isinstance(status, int) and not isinstance(status, bool) and 100 <= status <= 599:
                statuses.add(status)
            if collect_proof is not None:
                collect_proof(method, value, status, response.get("headers") if isinstance(response, dict) else None)
        ordered = sorted(requests_seen)
        return {"items": [{"method": method, "url": url,
                           **({"http_statuses": sorted(requests_seen[(method, url)])} if requests_seen[(method, url)] else {})}
                          for method, url in ordered[:limit]],
                "total": len(ordered), "truncated": limit is not None and len(ordered) > limit,
                "source": "zap_har_before_active"}
    except (OSError, UnicodeError, ValueError, TypeError, AttributeError):
        return None


def _read_active_attempted_requests(path: str, target: str, extra_origin: str | None = None,
                                    limit: int | None = None,
                                    max_bytes: int | None = None,
                                    before_active_path: str | None = None) -> dict | None:
    """Read post-Active HAR entries carrying ZAP's injected scan marker.

    Retain method, redacted URL, HTTP status, marked rule IDs and safe test-value
    samples. Credentials, arbitrary values and response bodies are not saved.
    """
    def load_entries(har_path):
        if (not har_path or not os.path.isfile(har_path) or
                (max_bytes is not None and os.path.getsize(har_path) > max_bytes)):
            return None
        return iter_har_entries(har_path)

    marked_statuses = {}
    marked_rule_ids = {}
    plain_rule_statuses = {}
    marked_values = {}
    marked_sample_keys = {}

    def record_values(key, request, parsed, response_status):
        from dast.dast_coverage import _displayable_zap_attack
        values = []
        incomplete = False
        sensitive = re.compile(r"(?i)pass|token|secret|auth|cookie|session|api.?key|credential|email|user|[cx]srf|antiforgery")
        try:
            values.extend(("query", value, bool(sensitive.search(name))) for name, value in parse_qsl(parsed.query, keep_blank_values=True))
        except ValueError:
            incomplete = True
        decoded_path = unquote(parsed.path or "")
        if _displayable_zap_attack(decoded_path):
            values.append(("path", decoded_path, False))
        headers = request.get("headers")
        if isinstance(headers, list):
            for header in headers:
                if not isinstance(header, dict):
                    continue
                name, value = str(header.get("name") or ""), header.get("value")
                if name.casefold() != "x-zap-scan-id" and not sensitive.search(name) and _displayable_zap_attack(value):
                    values.append(("header", value, False))
        post = request.get("postData")
        body_unparsed = False
        if isinstance(post, dict):
            body = post.get("text")
            mime = str(post.get("mimeType") or "").lower()
            params = post.get("params")
            parsed_params = isinstance(params, list) and (not body or "multipart/" in mime)
            if parsed_params:
                for item in params:
                    if isinstance(item, dict) and not item.get("fileName") and isinstance(item.get("value"), str):
                        values.append(("body", item["value"], bool(sensitive.search(str(item.get("name") or "")))))
                    else:
                        body_unparsed = True
            if parsed_params:
                pass
            elif isinstance(body, str):
                if "json" in mime:
                    try:
                        parsed_body = json.loads(body)
                        def collect(value):
                            pending = [(value, False)]
                            while pending:
                                value, hidden = pending.pop()
                                if isinstance(value, dict):
                                    pending.extend((nested, hidden or bool(sensitive.search(str(name))))
                                                   for name, nested in value.items())
                                elif isinstance(value, list):
                                    pending.extend((nested, hidden) for nested in value)
                                elif isinstance(value, (str, int, float, bool)):
                                    values.append(("body", str(value), hidden))
                        collect(parsed_body)
                    except (ValueError, TypeError, RecursionError):
                        body_unparsed = True
                elif "application/x-www-form-urlencoded" in mime:
                    try:
                        values.extend(("body", value, bool(sensitive.search(name))) for name, value in parse_qsl(body, keep_blank_values=True))
                    except ValueError:
                        body_unparsed = True
                elif "xml" in mime and not re.search(r"(?i)<!\s*(?:doctype|entity)", body):
                    try:
                        root = ET.fromstring(body)
                        def collect_xml(node):
                            pending = [(node, False)]
                            while pending:
                                node, hidden = pending.pop()
                                hidden = hidden or bool(sensitive.search(str(node.tag)))
                                if node.text:
                                    values.append(("body", node.text, hidden))
                                for name, value in node.attrib.items():
                                    values.append(("body", value, hidden or bool(sensitive.search(name))))
                                pending.extend((child, hidden) for child in node)
                        collect_xml(root)
                    except (ET.ParseError, ValueError):
                        body_unparsed = True
                elif mime.startswith("text/plain"):
                    values.append(("body", body, False))
                elif body:
                    body_unparsed = True
            elif body:
                body_unparsed = True
        if not values and not body_unparsed and not incomplete:
            return
        saved = marked_values.setdefault(key, {"samples": [], "masked_count": 0, "truncated": False})
        if body_unparsed or incomplete:
            saved["truncated"] = True
        for location, value, hidden in values:
            sample = None if hidden else _displayable_zap_attack(value)
            if sample is None:
                saved["masked_count"] += 1
            else:
                sample_map = marked_sample_keys.setdefault(key, {})
                record = sample_map.get((location, sample))
                if record is None:
                    record = {"location": location, "value": sample}
                    sample_map[(location, sample)] = record
                    saved["samples"].append(record)
                if isinstance(response_status, int) and not isinstance(response_status, bool) and 100 <= response_status <= 599:
                    statuses = record.setdefault("http_statuses", [])
                    if response_status not in statuses:
                        statuses.append(response_status)
                        statuses.sort()

    def route_counts(entries, marker_only=False):
        counts = {}
        for entry in entries:
            request = entry.get("request", {}) if isinstance(entry, dict) else {}
            headers = request.get("headers", []) if isinstance(request, dict) else []
            markers = [
                header.get("value") for header in (headers if isinstance(headers, list) else [])
                if isinstance(header, dict) and str(header.get("name") or "").casefold() == "x-zap-scan-id"
            ] if marker_only else []
            if marker_only and not markers:
                continue
            method, value = str(request.get("method", "")).upper(), request.get("url", "")
            if method not in {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"} or not isinstance(value, str):
                continue
            try:
                if not _in_any_dast_scope(value, (target, extra_origin)):
                    continue
                parts = urlsplit(value)
                if parts.username or parts.password:
                    continue
                segments, prior_sensitive = [], False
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
            key = (method, clean, (_active_route_private_id(method, value) or "") if "{value}" in clean else "")
            counts[key] = counts.get(key, 0) + 1
            if marker_only:
                rule_id = None
                if len(markers) == 1 and isinstance(markers[0], str):
                    value = markers[0].strip()
                    if re.fullmatch(r"[1-9][0-9]{0,9}", value) and int(value) <= 2_147_483_647:
                        rule_id = int(value)
                        marked_rule_ids.setdefault(key, set()).add(rule_id)
                response = entry.get("response", {}) if isinstance(entry, dict) else {}
                status = response.get("status") if isinstance(response, dict) else None
                record_values(key, request, parts, status)
                if isinstance(status, int) and not isinstance(status, bool) and 100 <= status <= 599:
                    marked_statuses.setdefault(key, set()).add(status)
                    if (rule_id is not None and not parts.query and not request.get("queryString")
                            and not request.get("postData") and request.get("bodySize", 0) in (0, None)):
                        plain_rule_statuses.setdefault(key, {}).setdefault(rule_id, set()).add(status)
        return counts

    try:
        entries = load_entries(path)
        if entries is None:
            return None
        attempted = route_counts(entries, marker_only=True)
        source = "zap_har_after_active_marker"
        if not attempted:
            before_entries = load_entries(before_active_path)
            if before_entries is None:
                return None
            before_counts = route_counts(before_entries)
            after_counts = route_counts(load_entries(path))
            attempted = {
                key: count for key, count in after_counts.items()
                if count > before_counts.get(key, 0)
            }
            source = "zap_har_before_after_delta"
        ordered = sorted(attempted)
        return {"items": [{"method": method, "url": url,
                           **({"route_id": route_id} if route_id and source == "zap_har_after_active_marker" else {}),
                           **({"http_statuses": sorted(marked_statuses[(method, url, route_id)])}
                              if source == "zap_har_after_active_marker" and (method, url, route_id) in marked_statuses else {}),
                           **({"rule_ids": sorted(marked_rule_ids[(method, url, route_id)])}
                              if source == "zap_har_after_active_marker" and (method, url, route_id) in marked_rule_ids else {}),
                           **({"rule_unparameterized_http_statuses": {
                               str(rule): sorted(statuses) for rule, statuses in
                               sorted(plain_rule_statuses[(method, url, route_id)].items())}}
                              if source == "zap_har_after_active_marker" and (method, url, route_id) in plain_rule_statuses else {}),
                           **({"request_values": marked_values[(method, url, route_id)]}
                              if source == "zap_har_after_active_marker" and (method, url, route_id) in marked_values else {})}
                          for method, url, route_id in ordered[:limit]],
                "total": len(ordered), "truncated": limit is not None and len(ordered) > limit,
                "source": source}
    except (OSError, UnicodeError, ValueError, TypeError, AttributeError):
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
        return sast_fingerprint(item)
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


def _preferred_duplicate_indices(items, fingerprints):
    """Choose an evidence-consistent highest-severity record per identity."""
    rank = {"critical": 5, "high": 4, "medium": 3, "low": 2, "informational": 1, "unknown": 0}
    chosen = {}
    for index, (item, fingerprint) in enumerate(zip(items, fingerprints)):
        key = (item.get("tool"), fingerprint)
        original = normalized_scanner_severity(item.get("tool"), item.get("raw"))
        valid = original is not None and original == item.get("severity")
        score = (valid, rank.get(original, -1) if valid else -1)
        if key not in chosen or score > chosen[key][0]:
            chosen[key] = (score, index)
    return [index for _score, index in chosen.values()]


def _seed_source_index(rows, approved, target, extra):
    """Index provenance only. The caller owns selection and order of the execution URLs."""
    groups = {}
    for item in rows:
        if not isinstance(item, dict):
            continue
        path, scope = item.get("path"), item.get("origin_scope")
        if (item.get("method") != "GET" or not isinstance(path, str) or not path.startswith("/")
                or "?" in path or "#" in path or scope not in ("target", "extra", "auto")
                or not isinstance(item.get("sources"), list) or has_dast_execution_placeholder(path)):
            continue
        origin = extra if scope == "extra" else target
        if "url" in item:
            url = _safe_dast_seed_url(item["url"], (target, extra))
            if not url or (scope != "auto" and
                           _dast_seed_url_from_inventory_path(origin, path, (target, extra)) != url):
                continue
        elif scope == "auto" and extra:
            continue
        else:
            url = _dast_seed_url_from_inventory_path(origin, path, (target, extra))
        if url and url in approved:
            groups.setdefault(("GET", url), []).append(item)
    return groups


def _merge_seed_sources(url, items):
    """Combine attribution before masking. A conflicting run ID is left unknown."""
    labels = list(dict.fromkeys(label[:40] for item in items for label in item["sources"]
                                if isinstance(label, str)))
    files = list(dict.fromkeys(value[:500] for item in items for value in item.get("source_files", [])
                               if isinstance(value, str)))
    scope = next((item["origin_scope"] for item in items if item["origin_scope"] != "auto"), "auto")
    row = {"method": "GET", "url": url, "path": urlsplit(url).path[:500] or "/", "origin_scope": scope,
           "sources": labels or ["Inventory"], "source_files": files,
           "sast_priority": any(item.get("sast_priority") for item in items),
           "observed_by_zap": any(item.get("observed_by_zap") for item in items)}
    if "DAST trước" in labels:
        ids = {item["_source_run_id"] for item in items if "DAST trước" in item["sources"]
               and type(item.get("_source_run_id")) is int and item["_source_run_id"] > 0}
        row["source_run_id"] = next(iter(ids)) if len(ids) == 1 else None
    return row


def run_zap_scan(target_url: str, profile: str = "baseline", auth: dict | None = None,
                 scan_preset: str = "balanced", target_type: str = "auto",
                 api_definition_url: str | None = None,
                 web_discovery: str = "traditional", client_hint: bool = False,
                 extra_origin: str | None = None, seed_urls=None,
                 seed_guidance=None, active_guidance=None, active_route_urls=None) -> list[dict]:
    """Run a passive baseline or an explicitly authorized active ZAP scan."""
    if profile not in {"baseline", "active"}:
        raise ScannerError("DAST profile không hợp lệ")
    if baseline_auth_blocked(profile, auth):
        raise ScannerError(BASELINE_PUBLIC_ONLY)
    if scan_preset not in DAST_ACTIVE_PRESETS:
        raise ScannerError("Chế độ thời gian DAST không hợp lệ")
    if target_type not in {"web", "openapi", "auto"}:
        raise ScannerError("Loại target DAST không hợp lệ")
    if web_discovery not in {"traditional", "client"}:
        raise ScannerError("Chế độ khám phá web DAST không hợp lệ")
    if target_type == "openapi":
        if profile != "active":
            raise ScannerError("API Scan yêu cầu Active profile và URL OpenAPI/Swagger")
        if not api_definition_url:
            _require_dast_execution_url(api_definition_url, "URL tài liệu API")
    if target_type == "web" and web_discovery == "client" and profile != "active":
        raise ScannerError("Client Spider yêu cầu Active Scan")
    if target_type == "web" and web_discovery == "client" and auth and auth.get("mode") == "form":
        raise ScannerError("Client Spider hiện hỗ trợ không đăng nhập hoặc token API; Form POST dùng Traditional")
    if auth and auth.get("mode") == "browser" and target_type != "auto" and not (target_type == "web" and web_discovery == "client"):
        raise ScannerError("Đăng nhập trình duyệt chỉ hỗ trợ Web SPA · Client Spider")
    _validate_dast_scan_inputs(profile, target_url, extra_origin, api_definition_url, auth)
    active_guidance = active_guidance if isinstance(active_guidance, dict) else {}
    if profile == "active":
        if active_guidance.get("_blocked_exclusion_urls"):
            _reject_dast_candidate_url("history", "exclusion", "invalid", code="invalid_exclusion_url")
        if (seed_guidance or {}).get("_blocked_history_urls") or active_guidance.get("_blocked_history_urls"):
            _reject_dast_candidate_url("history", "seed", "invalid", code="invalid_historical_url")
        for urls, label in ((seed_urls, "URL dẫn đường"), (active_route_urls, "URL trong danh sách kiểm thử"),
                            (active_guidance.get("_verification_urls"), "URL xác minh lại")):
            for url in urls or ():
                _require_dast_execution_url(url, label, configured=False)
    ensure_docker_available()
    target = validate_dast_target(target_url)
    extra = validate_dast_extra_origin(extra_origin)
    active_mode = str(active_guidance.get("mode") or "full_scope")
    safe_seed_urls, safe_seed_set = [], set()
    for candidate in seed_urls or []:
        if profile == "baseline" and not is_baseline_navigation(candidate):
            continue
        safe = _safe_dast_seed_url(candidate, (target, extra))
        if safe and safe not in safe_seed_set:
            safe_seed_urls.append(safe)
            safe_seed_set.add(safe)
    safe_active_route_urls, safe_active_set = [], set()
    for candidate in active_route_urls or []:
        safe = _safe_dast_seed_url(candidate, (target, extra))
        if safe and safe not in safe_active_set:
            safe_active_route_urls.append(safe)
            safe_active_set.add(safe)
    priority_active_urls = []
    for candidate in active_guidance.get("_verification_urls", []):
        safe = _safe_dast_seed_url(candidate, (target, extra))
        if safe and safe not in priority_active_urls:
            priority_active_urls.append(safe)
    for item in active_guidance.get("planned", []):
        if isinstance(item, dict) and item.get("reason") == "verify_after_fix":
            candidate = item.get("url")
            safe = _safe_dast_seed_url(candidate, (target, extra))
            if safe and safe not in priority_active_urls:
                if profile == "active":
                    _require_dast_execution_url(candidate, "URL xác minh trong kế hoạch", configured=False)
                priority_active_urls.append(safe)
    # Planned routes enter the fresh session first; all remaining seeds follow.
    if profile == "active" and active_mode in {"incremental", "full_scope"}:
        safe_seed_urls = safe_active_route_urls + [url for url in safe_seed_urls if url not in safe_active_set]
    # OpenAPI import is the API endpoint seed.
    if target_type == "openapi":
        safe_seed_urls = []
    # A completed compatible DAST run gives short Active profiles a route
    # batch to continue from. Do not reuse an authenticated browser session:
    # browser login needs its crawler to establish a fresh session.
    reuse_known_routes = False
    excluded_active_urls, excluded_active_set = [], set()
    if profile == "active" and scan_preset != "deep":
        for value in active_guidance.get("excluded_urls", []):
            safe = _require_dast_exclusion_url(value, (target, extra))
            if safe not in excluded_active_set:
                excluded_active_urls.append(safe)
                excluded_active_set.add(safe)
        excluded_seed_urls = excluded_active_set - set(priority_active_urls)
        safe_seed_urls = [url for url in safe_seed_urls if url not in excluded_seed_urls]
    if profile == "active" and active_mode == "incremental":
        safe_seed_urls = [url for url in safe_active_route_urls if url in safe_seed_urls]
    elif profile == "active" and active_mode == "no_new_eligible_routes":
        safe_seed_urls = []
    # The first scan still needs discovery. A short scan with no compatible
    # inventory keeps one matching crawler as a bounded fallback.
    guided_fast = bool(
        profile == "active" and scan_preset in {"demo", "fast"} and safe_seed_urls
        and target_type != "openapi" and not reuse_known_routes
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
                           "architecture_openapi_probe_hint", "auth_context_key", "code_commit_hash",
                           "latest_push_commit",
                           "total", "note"}
                and isinstance(value, (int, str, type(None)))}
    api_document_summary = (seed_guidance or {}).get("repository_api_documents")
    if isinstance(api_document_summary, dict):
        guidance["repository_api_documents"] = api_document_summary
    raw_seed_routes = (seed_guidance or {}).get("seed_routes")
    candidates = (seed_guidance or {}).get('code_route_candidates')
    if isinstance(candidates, list):
        guidance['code_route_candidates'] = [dict(item) for item in candidates if isinstance(item, dict)]
    candidates = (seed_guidance or {}).get('inventory_candidates')
    if isinstance(candidates, list):
        guidance['inventory_candidates'] = [dict(item) for item in candidates if isinstance(item, dict)]
    if isinstance(raw_seed_routes, list):
        sources_by_key = _seed_source_index(raw_seed_routes, safe_seed_set, target, extra)
        safe_route_snapshot = []
        used_source_rows = []
        for url in safe_seed_urls:
            items = sources_by_key.get(("GET", url))
            if items:
                row = _merge_seed_sources(url, items)
                safe_route_snapshot.append(row)
                used_source_rows.append(dict(row, _source_site_tree=any(
                    item.get("_source_site_tree") for item in items if "DAST trước" in item["sources"])))
            else:
                path = urlsplit(url).path or "/"
                safe_route_snapshot.append({"method": "GET", "path": path[:500],
                                            "origin_scope": "target" if _is_dast_url_in_scope(url, target) else "extra",
                                            "sources": ["Danh sách kiểm thử"],
                                            "sast_priority": url in priority_active_urls, "observed_by_zap": None,
                                            "url": url})
        guidance["seed_routes"] = safe_route_snapshot
        guidance["from_endpoint_inventory"] = len(used_source_rows)
        guidance["from_code_routes"] = sum("Route Code Scan" in item["sources"] for item in used_source_rows)
        guidance["from_sast_priority_routes"] = sum(bool(item.get("sast_priority")) for item in used_source_rows)
        guidance["from_previous_dast"] = sum("DAST trước" in item["sources"] and not item.get("_source_site_tree") for item in used_source_rows)
        guidance["from_previous_discovered_urls"] = sum("DAST trước" in item["sources"] and bool(item.get("_source_site_tree")) for item in used_source_rows)
        guidance["from_unobserved_catalogue"] = sum(bool({"Route Code Scan", "OpenAPI"}.intersection(item["sources"])) and not item.get("observed_by_zap") for item in used_source_rows)
        guidance["from_observed_inventory"] = sum(bool(item.get("observed_by_zap")) for item in used_source_rows)
        source_run_ids = [row["source_run_id"] for row in used_source_rows if row.get("source_run_id")]
        guidance["previous_dast_run_id"] = max(source_run_ids) if source_run_ids else None
    if guidance:
        guidance["total"] = len(safe_seed_urls)
        if target_type == "openapi":
            # OpenAPI uses its dedicated import job.
            guidance["from_unobserved_catalogue"] = 0
            guidance["from_observed_inventory"] = 0
        guidance["guided_fast"] = guided_fast
        guidance["reuse_known_routes"] = reuse_known_routes
        guidance["crawler_strategy"] = (
            "reuse_known_routes" if reuse_known_routes else
            ("one_matching_crawler" if guided_fast else "full_discovery")
        )
    safe_active_guidance = {
        key: value for key, value in active_guidance.items()
        if key in {"version", "mode", "planned_total", "previously_attempted_total",
                   "previous_active_run_id", "eligible_total", "verification_priority_total", "context_key"}
        and isinstance(value, (int, str, type(None)))
    }
    planned_snapshot = []
    for item in active_guidance.get("planned", []) if isinstance(active_guidance.get("planned"), list) else []:
        if not isinstance(item, dict):
            continue
        key = _active_route_url_key(item.get("method"), item.get("url"))
        if key:
            planned_snapshot.append({
                "method": key[0], "url": key[1],
                **({"route_id": item["route_id"]} if isinstance(item.get("route_id"), str)
                   and re.fullmatch(r"[0-9a-f]{64}", item["route_id"]) else {}),
                "path": urlsplit(key[1]).path[:500],
                "origin_scope": str(item.get("origin_scope") or "target")[:12],
                "reason": str(item.get("reason") or "not_attempted_before")[:40],
            })
    # Deep scans may deliberately seed a wider known scope.  Preserve the
    # same bounded list in the receipt so the detail page does not claim more
    # planned routes than it can show.
    safe_active_guidance["planned"] = planned_snapshot
    safe_active_guidance["route_evidence_version"] = 2
    for list_key in ("previous_attempted", "deferred"):
        safe_items = []
        for item in active_guidance.get(list_key, []) if isinstance(active_guidance.get(list_key), list) else []:
            if not isinstance(item, dict):
                continue
            key = _active_route_url_key(item.get("method"), item.get("url"))
            if key:
                safe_item = {"method": key[0], "url": key[1]}
                if isinstance(item.get("route_id"), str) and re.fullmatch(r"[0-9a-f]{64}", item["route_id"]):
                    safe_item["route_id"] = item["route_id"]
                if isinstance(item.get("run_id"), int) and item["run_id"] > 0:
                    safe_item["run_id"] = item["run_id"]
                safe_items.append(safe_item)
        safe_active_guidance[list_key] = safe_items
    if extra and (target_type != "auto" or (auth and auth.get("mode") not in {"browser", "api_jwt", "oauth2_password"})):
        raise ScannerError("Origin bổ sung hiện chỉ hỗ trợ luồng tự động không đăng nhập hoặc đăng nhập trình duyệt.")
    if auth and auth.get("login_url"):
        normalized_login = validate_dast_target(auth["login_url"])
        if not _is_dast_url_in_scope(normalized_login, target) and not (
                extra and auth.get('mode') in {'api_jwt', 'oauth2_password'} and _is_dast_url_in_scope(normalized_login, extra)):
            raise ScannerError("Login URL phải nằm trong phạm vi Target DAST.")
    if auth and auth.get("verify_url"):
        verify = validate_dast_target(auth["verify_url"])
        if not _in_any_dast_scope(verify, (target, extra)):
            raise ScannerError("URL kiểm tra đăng nhập phải nằm trong phạm vi được ủy quyền.")
    if extra and auth and auth.get('mode') in {'api_jwt', 'oauth2_password'}:
        if not auth.get('login_url') or not auth.get('verify_url') or not (
                _is_dast_url_in_scope(validate_dast_target(auth['login_url']), extra)
                and _is_dast_url_in_scope(validate_dast_target(auth['verify_url']), extra)):
            raise ScannerError('Login URL và URL kiểm tra API phải cùng origin backend bổ sung.')
        if str(auth.get('header_name') or '').lower() != 'authorization':
            raise ScannerError('API JWT hai origin chỉ hỗ trợ Authorization header.')
        if auth.get('header_prefix') != 'Bearer ':
            raise ScannerError('API JWT hai origin chỉ hỗ trợ Bearer token.')
        try:
            anonymous = probe_docker_urls({'auth_check': validate_dast_target(auth['verify_url'])}).get('auth_check', {})
        except ScanStopUnconfirmed:
            raise
        except (RuntimeError, OSError, subprocess.TimeoutExpired) as error:
            raise ScannerError('Không xác minh được URL API khi chưa đăng nhập.') from error
        if not anonymous.get('reachable') or anonymous.get('http_status') not in {401, 403}:
            raise ScannerError('URL kiểm tra API phải từ chối request chưa đăng nhập bằng HTTP 401 hoặc 403.')
    api_definition = validate_dast_target(api_definition_url) if api_definition_url else None
    architecture_classification = str((seed_guidance or {}).get("architecture_classification") or "")
    architecture_openapi_hint = bool((seed_guidance or {}).get("architecture_openapi_probe_hint"))
    # Automatic OpenAPI probing is not a blind four-URL sweep.  It runs only
    # when the user supplied a same-scope document URL or the latest full
    # Code Scan found a static OpenAPI/Swagger resource or supporting runtime.
    should_probe_openapi = bool(target_type == "auto" and (api_definition or architecture_openapi_hint))
    api_only_hint = architecture_classification == "api_service_or_unknown"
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
        spider_minutes = _bounded_env_int("DAST_ACTIVE_SPIDER_MINUTES", 10 if scan_preset == "deep" else 5, 1, 15)
        active_minutes = _bounded_env_int("DAST_ACTIVE_SCAN_MINUTES", preset["active_minutes"], 1, 30)
        # OpenAPI scans do not need web crawling.
        scan_options = ["-T", "5"] if target_type == "openapi" else ["-m", str(spider_minutes), "-T", "5"]
        # Use supported ZAP scanner configuration keys.
        zap_config.extend([
            f"-config scanner.maxScanDurationInMins={active_minutes}",
            "-config scanner.maxRuleDurationInMins=1",
        ])
        ajax_setting = os.environ.get("DAST_ACTIVE_AJAX_SPIDER")
        ajax_enabled = preset["ajax"] if ajax_setting is None else ajax_setting == "1"
        # A wider time budget does not itself justify a second crawler.  The
        # selected crawler still comes from the detected architecture or an
        # explicit web-discovery choice.
        if ajax_enabled and target_type == "web" and web_discovery == "client":
            scan_options.insert(2, "-j")
        # Process timeout covers crawling and Active Scan.
        crawl_seconds = (spider_minutes * 60 if target_type == "auto" and not reuse_known_routes
                         else (spider_minutes * 60 if ajax_enabled and target_type == "web" and web_discovery == "client" else 0))
        minimum_timeout = active_minutes * 60 + crawl_seconds + 180
        requested_timeout = _bounded_env_int(
            "DAST_ACTIVE_TIMEOUT_SECONDS", minimum_timeout, 300, 3600,
        )
        timeout = max(requested_timeout, minimum_timeout)
    else:
        spider_minutes = _bounded_env_int("DAST_BASELINE_SPIDER_MINUTES", 5, 1, 15)
        scan_options = ["-m", str(spider_minutes)]
        timeout = spider_minutes * 60 + 300
        active_minutes = 1
    # Store only authorized OpenAPI operation metadata.
    openapi_routes = []
    if target_type == "openapi":
        explicit_spec = probe_openapi_spec(target, api_definition)
        if explicit_spec and isinstance(explicit_spec.get("document"), dict):
            openapi_routes = openapi_route_metadata(explicit_spec["document"])

    with tempfile.TemporaryDirectory(prefix="secpipe_zap_") as report_dir:
        passive_observer_key = None
        active_rule_observer_added = False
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
                header_name, header_value = (_get_api_auth_header(auth, require_bearer_type=True)
                                             if extra and auth.get('mode') == 'oauth2_password'
                                             else _get_api_auth_header(auth))
                _write_zap_replacer_config(report_dir, header_name, header_value,
                                           extra if extra and auth.get('mode') in {'api_jwt', 'oauth2_password'} else target)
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
            # Active website scans need the Automation Plan even when this is
            # the first run with no seeds.  It writes the post-Active HAR
            # receipt used for route history. Explicit OpenAPI keeps its
            # dedicated scanner path, whose operation coverage is recorded
            # separately from this route receipt.
            use_automation = (profile == "baseline" or (profile == "active" and target_type != "openapi") or
                              target_type == "auto" or bool(safe_seed_urls) or
                              (target_type == "web" and (web_discovery == "client" or bool(form_login))))
            if use_automation:
                spec = None
                scoped_specs = []
                if profile == "baseline" or target_type == "auto" or safe_seed_urls:
                    # Probe a known candidate only.  A normal website with no
                    # OpenAPI/Swagger resource found by configuration or Code
                    # Scan proceeds directly to its selected web crawler.
                    scoped_specs = (_probe_scoped_openapi_sources(target, extra, api_definition)
                                    if should_probe_openapi else [])
                    spec = next((item for _scope, item in scoped_specs if item.get("document")),
                                scoped_specs[0][1] if scoped_specs else None)
                    for spec_scope, found_spec in scoped_specs:
                        if isinstance(found_spec.get("document"), dict):
                            openapi_routes.extend({**route, "origin": spec_scope}
                                                  for route in openapi_route_metadata(found_spec["document"]))
                    allowed_seeds = (set(safe_active_route_urls) if profile == 'active' and active_mode == 'incremental'
                                     else set() if profile == 'active' and active_mode == 'no_new_eligible_routes'
                                     else None)
                    confirmed = _confirm_code_seeds_from_openapi(
                        guidance.get('code_route_candidates', []), scoped_specs, target, extra, auth, allowed_seeds)
                    for url in confirmed:
                        if profile == "baseline" and not is_baseline_navigation(url):
                            continue
                        if url not in safe_seed_urls:
                            safe_seed_urls.append(url)
                        existing = next((row for row in guidance.get('seed_routes', []) if row.get('url') == url), None)
                        if existing:
                            existing['sources'] = list(dict.fromkeys(existing.get('sources', []) + ['OpenAPI', 'Route Code Scan']))
                        else:
                            guidance.setdefault('seed_routes', []).append({
                                'method': 'GET', 'path': urlsplit(url).path, 'url': url,
                                'origin_scope': 'target' if _is_dast_url_in_scope(url, target) else 'extra',
                                'sources': ['OpenAPI', 'Route Code Scan'], 'observed_by_zap': False})
                    guidance['total'] = len(safe_seed_urls)
                    prepared_auth = dict(auth) if auth else None
                    if prepared_auth and form_login:
                        prepared_auth["login_url"] = form_login
                    if profile == "baseline" and prepared_auth:
                        prepared_auth["verify_url"] = validate_dast_target(prepared_auth["verify_url"])
                    if prepared_auth and browser_login_url:
                        prepared_auth["login_url"] = browser_login_url
                        if prepared_auth.get("verify_url"):
                            prepared_auth["verify_url"] = validate_dast_target(prepared_auth["verify_url"])
                    if prepared_auth and extra and prepared_auth.get('mode') in {'api_jwt', 'oauth2_password'}:
                        prepared_auth['verify_url'] = validate_dast_target(prepared_auth['verify_url'])
                    plan_path = _write_auto_dast_plan(report_dir, target, spider_minutes, active_minutes,
                                                       profile, prepared_auth,
                                                       client_hint=client_hint or web_discovery == "client", extra_origin=extra,
                                                       seed_urls=safe_seed_urls, guided_fast=guided_fast,
                                                       active_route_urls=safe_active_route_urls,
                                                       active_mode=active_mode,
                                                       reuse_known_routes=reuse_known_routes,
                                                       api_only_hint=api_only_hint, discover_new=True,
                                                       excluded_active_urls=excluded_active_urls,
                                                       priority_active_urls=priority_active_urls,
                                                       openapi_documents=[(scope, item.get("document"))
                                                                          for scope, item in scoped_specs])
                else:
                    plan_path = _write_client_spider_plan(report_dir, target, spider_minutes, active_minutes, browser_login_url)
                    if profile == "active":
                        with open(plan_path, encoding="utf-8") as handle:
                            plan = json.load(handle)
                        _configure_incremental_active_scope(plan, safe_active_route_urls, active_mode)
                        with open(plan_path, "w", encoding="utf-8") as handle:
                            json.dump(plan, handle, ensure_ascii=False)
                if form_login and target_type != "auto" and profile == "active":
                    with open(plan_path, encoding="utf-8") as handle:
                        plan = json.load(handle)
                    _configure_form_plan(plan, form_login, auth)
                    active_context = next((context for context in plan["env"].get("contexts", [])
                                           if context.get("name") == "SentriAI Active"), None)
                    if active_context is not None:
                        discovery_context = plan["env"]["contexts"][0]
                        for key in ("authentication", "sessionManagement", "users"):
                            if key in discovery_context:
                                active_context[key] = json.loads(json.dumps(discovery_context[key]))
                    plan["jobs"] = [job for job in plan["jobs"]
                                    if job["type"] != "spiderClient" and
                                    (profile == "active" or job["type"] != "activeScan")]
                    for job in plan["jobs"]:
                        if job["type"] in {"spider", "activeScan"}:
                            job["parameters"]["user"] = "sentriai-test-user"
                    with open(plan_path, "w", encoding="utf-8") as handle:
                        json.dump(plan, handle, ensure_ascii=False)
                if profile in {"baseline", "active"} and zap_image == DEFAULT_ZAP_DOCKER_IMAGE:
                    passive_observer_key = add_passive_observer(plan_path, report_dir)
                    if profile == "active":
                        active_rule_observer_added = add_active_rule_observer(plan_path, report_dir)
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
            tool_timed_out = False
            result, was_stopped = _run_interruptible(
                command, timeout=timeout, env=docker_env, on_stop=stop_hook
            )
        except subprocess.TimeoutExpired as error:
            # The supervisor confirmed shutdown. Only consume an existing local
            # document. An interrupted authenticated job lacks final verification.
            if not stop_hook or auth or not os.path.isfile(report_path):
                raise ScannerError("Công cụ hết thời gian chờ.") from error
            tool_timed_out = was_stopped = True
            result = subprocess.CompletedProcess([], 1, "", "")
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
            diagnostic = _redact_scan_diagnostic(diagnostic_source.strip()).replace("\n", " ")[-3500:]
            if api_key:
                diagnostic = diagnostic.replace(api_key, "[REDACTED]")
            if auth:
                for secret in _dast_auth_secret_values(auth, locals().get("header_value")):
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
        api_runtime_check = (auth and auth.get('mode') in {'api_jwt', 'oauth2_password'}
                             and (extra or profile == "baseline"))
        if was_stopped and auth:
            raise ScanStopped('Lượt quét đã dừng trước khi xác minh phiên cuối lượt.')
        # Treat plan errors as failures except known completed warnings.
        if (use_automation and result.returncode and not was_stopped and
                (not xml_prolog_warnings or api_runtime_check or (profile == "baseline" and auth))):
            lines = [line for line in (result.stdout + "\n" + result.stderr).splitlines()
                     if any(mark in line.lower() for mark in ("error", "failur", "exception", "invalid"))]
            diagnostic = _redact_scan_diagnostic("\n".join(lines[-5:])).replace("\n", " ")[-1800:]
            if api_key:
                diagnostic = diagnostic.replace(api_key, "[REDACTED]")
            if auth:
                for secret in _dast_auth_secret_values(auth, locals().get("header_value")):
                    if secret:
                        diagnostic = diagnostic.replace(secret, "[REDACTED]")
            raise ScannerError(f"ZAP Automation Plan chưa hoàn thành (exit {result.returncode}): {diagnostic}")
        if api_runtime_check:
            verify_url = validate_dast_target(auth['verify_url'])
            if not _jwt_runtime_receipt_ok(plan_path, os.path.join(report_dir, 'auth-runtime.har'), verify_url, header_value):
                raise ScannerError('ZAP không lưu đủ bằng chứng kiểm tra phiên API trước và sau lượt quét.')
        if browser_login_url and automation_output.strip() and not was_stopped:
            if not re.search(r"(?im)^Job\s+spiderAjax\s+finished,\s+time taken:", automation_output):
                raise ScannerError(
                    "ZAP không xác nhận AJAX Spider đã hoàn thành; đã dừng quét để không thay thế crawler khác hoặc kết luận sai độ phủ."
                )
        discovery = (_read_discovered_urls(os.path.join(report_dir, "discovered-urls.txt"), target, extra_origin=extra)
                     if use_automation else None)
        rule_evidence = read_active_rule_evidence(report_dir, target, extra) if active_rule_observer_added else None
        if rule_evidence and discovery is None:
            discovery = {}
        if discovery is None and target_type == "openapi" and openapi_routes:
            discovery = {
                "total": 0, "urls": [], "truncated": False, "origins": [],
                "requests": {"total": 0, "items": []}, "strategy": "openapi_document",
            }
        if use_automation and discovery is not None:
            discovery["auth_context_kind"] = "authenticated" if auth else "public"
            discovery["auth_context_key"] = (seed_guidance or {}).get("auth_context_key")
            discovery["auth_identity_key"] = (seed_guidance or {}).get("auth_identity_key")
            collect_proof = None
            if passive_observer_key:
                from dast.passive_receipt import har_proof_collector
                collect_proof, har_proofs = har_proof_collector(passive_observer_key)
            discovery["requests"] = _read_discovered_requests(
                os.path.join(report_dir, "discovered-messages.har"), target, extra_origin=extra,
                collect_proof=collect_proof)
            selected_requests = (discovery['requests'] if profile == 'baseline' else
                                 _read_discovered_requests(os.path.join(report_dir, 'seed-messages.har'), target,
                                                           extra_origin=extra))
            request_keys = ({_active_route_url_key(item.get('method'), item.get('url'))
                             for item in selected_requests.get('items', []) if isinstance(item, dict)}
                            if isinstance(selected_requests, dict) else None)
            for item in guidance.get('seed_routes', []):
                key = _active_route_url_key('GET', item.get('url'))
                exact = bool(key and urlsplit(key[1]).path == urlsplit(item.get('url') or '').path)
                item['request_observed'] = (None if request_keys is None or not exact else key in request_keys)
            for item in guidance.get('code_route_candidates', []) + guidance.get('inventory_candidates', []):
                origin = extra if item.get('origin_scope') == 'extra' else target if item.get('origin_scope') == 'target' else None
                source_kinds = item.get('source_kinds') if isinstance(item.get('source_kinds'), list) else []
                if origin and item.get('server_bases') and "repository_openapi" in source_kinds:
                    api_urls = _repository_openapi_seed_urls(item, target, extra, origin)
                    url = api_urls[0] if len(api_urls) == 1 else None
                else:
                    url = _dast_seed_url_from_inventory_path(origin, item.get('path'), (target, extra)) if origin else None
                if profile == "baseline" and url and item.get('eligible') and not is_baseline_navigation(url):
                    item.update(eligible=False, reason="Đường dẫn bị loại bởi bộ lọc điều hướng Baseline.")
                item['selected'] = bool(item.get('eligible') and url in safe_seed_urls)
            from dast.dast_coverage import _safe_comparison_display_url
            code_run_id = guidance.get("code_run_id")
            for item in guidance.get('seed_routes', []):
                sources = item.get("sources", ())
                repo_document = item.get("origin_scope") == "auto" and "OpenAPI" in sources
                if type(code_run_id) is int and code_run_id > 0 and ("Route Code Scan" in sources or repo_document):
                    item["code_run_id"] = code_run_id
                safe_url = _safe_comparison_display_url(item.get('url'))
                if safe_url.startswith(('http://', 'https://')):
                    item['url'] = safe_url
                    item['path'] = urlsplit(safe_url).path
            for item in guidance.get('code_route_candidates', []) + guidance.get('inventory_candidates', []):
                path = item.get('path')
                path = path if isinstance(path, str) and path.startswith('/') else '/'
                key = _active_route_url_key('GET', 'http://sentriai.invalid' + path)
                if key:
                    item['path'] = urlsplit(_safe_comparison_display_url(key[1])).path
                if 'file' in item:
                    item['file'] = _redact_scan_diagnostic(item.get('file', ''))
            if passive_observer_key:
                receipt = read_passive_observer(report_dir, passive_observer_key, discovery, har_proofs=har_proofs())
                if receipt:
                    discovery["passive_receipt"] = receipt
            current_requests = discovery.get("requests")
            if ((seed_guidance or {}).get("_prior_request_comparable") and isinstance(current_requests, dict)
                    and not current_requests.get("truncated") and isinstance(current_requests.get("items"), list)):
                previous = {tuple(item) for item in (seed_guidance or {}).get("_prior_request_keys", [])
                            if isinstance(item, (tuple, list)) and len(item) == 2}
                current = {_active_route_url_key(item.get("method"), item.get("url"))
                           for item in current_requests["items"] if isinstance(item, dict)}
                current.discard(None)
                discovery["new_request_comparison"] = {"new_count": len(current - previous),
                                                       "basis": "same_auth_context_saved_requests"}
            discovery["strategy"] = "automatic" if target_type == "auto" else "guided_web"
            discovery["phase_seconds"] = _zap_phase_durations(automation_output)
            if profile == "active" and use_automation:
                discovery["active_diagnostics"] = _zap_active_diagnostics(automation_output, result.returncode)
            if rule_evidence:
                discovery["active_rule_evidence"] = rule_evidence
            if xml_prolog_warnings:
                discovery["recoverable_xml_prolog_warnings"] = xml_prolog_warnings
            discovery["client_policy"] = ("traditional_no_forms" if profile == "baseline" else
                                          "browser_auth_or_hint" if browser_login_url or client_hint else "if_modern_detected")
            discovery["crawler_strategy"] = ("traditional_spider" if profile == "baseline" else "one_matching_crawler")
            discovery["link_only_ajax"] = bool(browser_login_url)
            discovery["ajax_spider_confirmed"] = bool(browser_login_url)
            import_count = (sum(bool(_safe_openapi_discovery_document(item.get("document")))
                                for _scope, item in scoped_specs) if profile == "active" else 0)
            discovery["openapi_import_attempted"] = bool(import_count)
            discovery["openapi_version"] = spec.get("version") if spec else None
            discovery["openapi_probe_status"] = spec.get("status") if spec else None
            runtime_api_sources = []
            for scope, item in scoped_specs:
                document = item.get("document") if isinstance(item, dict) else None
                operations = openapi_route_metadata(document) if isinstance(document, dict) else []
                raw_operation_count = sum(
                    isinstance(path_item, dict) and sum(
                        str(method).lower() in {"get", "post", "put", "patch", "delete", "options", "head"}
                        for method in path_item
                    ) or 0
                    for path_item in document.get("paths", {}).values()
                ) if isinstance(document, dict) and isinstance(document.get("paths"), dict) else 0
                source_url = item.get("url") if isinstance(item, dict) else None
                if isinstance(source_url, str):
                    try:
                        source_parts = urlsplit(source_url)
                        if source_parts.scheme in {"http", "https"} and source_parts.netloc and _is_dast_url_in_scope(source_url, scope):
                            source_url = urlunsplit((source_parts.scheme, source_parts.netloc,
                                                     source_parts.path, "", ""))
                        else:
                            source_url = None
                    except ValueError:
                        source_url = None
                runtime_api_sources.append({
                    "origin": scope, "source_url": source_url, "version": item.get("version"),
                    "status": item.get("status"), "operation_count": raw_operation_count,
                    "endpoint_count": len(operations),
                    "duplicate_operations": max(0, raw_operation_count - len(operations)),
                    "methods": {method: sum(route.get("method") == method for route in operations)
                                for method in sorted({route.get("method") for route in operations})},
                })
            discovery["openapi_sources"] = runtime_api_sources
            if guidance:
                discovery["scan_guidance"] = guidance
            if profile == "active":
                active_har_path = os.path.join(report_dir, "active-messages.har")
                active_receipt = _read_active_attempted_requests(
                    active_har_path, target, extra_origin=extra,
                    before_active_path=os.path.join(report_dir, "discovered-messages.har"),
                )
                receipt_error = None
                discovery["active_routes"] = {
                    **safe_active_guidance,
                    "discovery_isolated": target_type == "auto",
                    "attempted": active_receipt.get("items", []) if isinstance(active_receipt, dict) else [],
                    "attempted_total": active_receipt.get("total") if isinstance(active_receipt, dict) else None,
                    "receipt_available": isinstance(active_receipt, dict),
                    "receipt_truncated": bool(active_receipt.get("truncated")) if isinstance(active_receipt, dict) else False,
                    "receipt_error": receipt_error,
                    "evidence": active_receipt.get("source") if isinstance(active_receipt, dict) else None,
                }
            if discovery["openapi_import_attempted"]:
                discovery["openapi_job"] = _zap_openapi_import_summary(result.stdout + "\n" + result.stderr, import_count)
            discovery["verify_before_active"] = bool(profile == "active" and browser_login_url and auth.get("verify_url"))
            if api_runtime_check:
                discovery['api_jwt_runtime_checks'] = 'before_and_after_scan'
            discovery["active_replay_without_forced_user"] = bool(profile == "active" and browser_login_url and extra)
        # Retain safe OpenAPI metadata for coverage only.
        if discovery is not None and openapi_routes:
            discovery["openapi_routes"] = openapi_routes
        report = _read_job_report(report_dir, report_path)
        if not auth:
            report = redact_csrf_data(report)
            discovery = redact_csrf_data(discovery)
        if auth:
            secrets = _dast_auth_secret_values(auth, locals().get("header_value"))
            if extra and auth.get('mode') in {'api_jwt', 'oauth2_password'} and any(
                    _redact_dast_payload(origin, secrets) != origin for origin in (target, extra)):
                raise ScannerError('Không thể lưu kết quả an toàn vì thông tin đăng nhập trùng một phần địa chỉ quét.')
            report = _redact_dast_payload(report, secrets)
            if discovery is not None:
                discovery = _redact_dast_payload(discovery, secrets)
                for key in ('auth_context_key', 'auth_identity_key'):
                    value = (seed_guidance or {}).get(key)
                    if isinstance(value, str) and re.fullmatch(r'[0-9a-f]{64}', value):
                        discovery[key] = value
                active_key = safe_active_guidance.get('context_key')
                if (isinstance(discovery.get('active_routes'), dict) and isinstance(active_key, str)
                        and re.fullmatch(r'[0-9a-f]{64}', active_key)):
                    discovery['active_routes']['context_key'] = active_key
                if extra and auth.get('mode') in {'api_jwt', 'oauth2_password'}:
                    discovery['api_jwt_runtime_checks'] = 'before_and_after_scan'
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
                                "export", "passiveScan-wait", "activeScan-config", "activeScan", "report"}:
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
    findings.timed_out = tool_timed_out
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
    if scan_run is not None and (scan_run.project_id != project.id or scan_run.scan_scope != scan_scope):
        raise ScannerError("Lượt quét không thuộc dự án hoặc không đúng loại tác vụ.")
    # Queued jobs retain their requested profile.
    scan_profile = (scan_run.scan_profile
                    if scan_run and scan_scope == "dast" and scan_run.scan_profile != "legacy"
                    else (project.dast_profile if scan_scope == "dast" else "code"))
    repo_path = None
    lifetime = TaskLifetime(scan_run.task_limit_seconds if scan_run is not None and scan_scope == "dast" else None)
    if scan_scope == "dast":
        lifetime.runner = _run_interruptible
        lifetime.mark("preparation_started")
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
            code_scan_include_tests=(project.code_scan_include_tests if scan_scope == "code" else None),
        )
        session.add(scan_run)
        session.commit()
    else:
        # Claim only queued work.
        claimed = (session.query(ScanRun).filter_by(id=scan_run.id, project_id=project.id,
                                                     scan_scope=scan_scope, status="queued")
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
        job_project_id, job_run_id = project.id, scan_run.id
        all_raw_findings = []
        if scan_scope == "code" and repo_path and not scan_run.commit_hash and os.path.isdir(os.path.join(repo_path, ".git")):
            try:
                head = subprocess.run(["git", "-C", repo_path, "rev-parse", "HEAD"],
                                      capture_output=True, text=True, timeout=10, env=_git_base_environment())
                revision = head.stdout.strip().lower()
                if head.returncode == 0 and re.fullmatch(r"[0-9a-f]{40}", revision):
                    scan_run.commit_hash = revision
                    session.commit()
            except (OSError, subprocess.TimeoutExpired):
                pass
        def requested_stop_status():
            with session.no_autoflush:
                return session.query(ScanRun.status).filter_by(id=job_run_id, project_id=job_project_id).scalar()

        def stop_requested():
            state = requested_stop_status()
            if state != "running":
                lifetime.mark("stop_requested")
                return True
            return lifetime.stop_due(session, job_project_id, job_run_id)

        def persist_phase(name):
            # Only publish progress. Results and successful tool status stay private until commit.
            lifetime.mark(name)
            changed = session.query(ScanRun).filter(
                ScanRun.id == job_run_id, ScanRun.project_id == job_project_id,
                ScanRun.status.in_(("running", "stopping", "cancelling")),
            ).update({ScanRun.task_timing_json: lifetime.snapshot()}, synchronize_session=False)
            if not changed:
                session.rollback()
                return False
            session.commit()
            return True

        if stop_requested():
            status = requested_stop_status()
            if status not in {"stopping", "cancelling"}:
                session.expire(scan_run)
                return scan_run
            cancelling = status == "cancelling"
            message = ("Đã hủy trước khi chạy công cụ; không có kết quả được lưu." if cancelling else
                       "Đã đạt mốc dừng trước khi chạy công cụ." if lifetime.reached else
                       "Đã dừng theo yêu cầu trước khi chạy công cụ; không có finding để lưu.")
            changes = {ScanRun.status: "cancelled" if cancelling else "stopped",
                       ScanRun.finished_at: datetime.now(timezone.utc), ScanRun.error_message: message}
            if scan_scope == "dast":
                lifetime.mark("save_prepared")
                changes[ScanRun.task_timing_json] = lifetime.snapshot()
            session.query(ScanRun).filter_by(id=job_run_id, project_id=job_project_id, status=status).update(
                changes, synchronize_session=False)
            session.commit()
            session.expire(scan_run)
            return scan_run
        if scan_scope == "dast":
            if not project.dast_enabled or not project.dast_target_url:
                raise ScannerError("DAST chưa được bật hoặc chưa có target URL")
            if not project.dast_authorized:
                raise ScannerError("Cần xác nhận quyền kiểm thử trong cấu hình DAST trước khi quét")
            if scan_run.dast_target_snapshot and scan_run.dast_target_snapshot != project.dast_target_url:
                raise ScannerError("Target DAST đã thay đổi sau khi đưa vào hàng đợi; hãy quét lại với cấu hình mới.")
            dast_auth = None
            if (baseline_auth_blocked(scan_profile, project.dast_auth_enabled)
                    or baseline_auth_blocked(project.dast_profile, project.dast_auth_enabled)):
                lifetime.mark("save_prepared")
                session.query(ScanRun).filter_by(
                    id=job_run_id, project_id=job_project_id, status="running",
                ).update({
                    ScanRun.status: "failed", ScanRun.finished_at: datetime.now(timezone.utc),
                    ScanRun.error_message: BASELINE_RESAVE, ScanRun.task_end_reason: "configuration_error",
                    ScanRun.task_timing_json: lifetime.snapshot(),
                }, synchronize_session=False)
                session.commit()
                session.expire(scan_run)
                return scan_run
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
            api_definition_url = (scan_run.dast_api_definition_url or project.dast_api_definition_url
                                  if target_type == "openapi" else None)
            web_discovery = (scan_run.dast_web_discovery or project.dast_web_discovery or "traditional")
            try:
                dast_seed = _dast_seed_guidance(
                    session, project.id, validate_dast_target(project.dast_target_url),
                    validate_dast_extra_origin(project.dast_extra_origin), project.repository_generation,
                    auth=dast_auth, isolate_context=True)
            except ScannerError:
                # Historic metadata never blocks a valid new scan.
                dast_seed = {"urls": [], "metadata": {}}
            except (TypeError, ValueError, LookupError, AttributeError) as error:
                logging.getLogger(__name__).error(
                    "DAST run=%s stage=route_metadata error=%s", job_run_id, type(error).__name__)
                raise ScannerError(_ROUTE_PREPARATION_FAILURE) from error
            try:
                context_key = _dast_auth_context_key(
                    project.id, dast_auth, dast_seed["metadata"].get("code_commit_hash") or
                    dast_seed["metadata"].get("code_run_id"),
                    validate_dast_target(project.dast_target_url),
                    validate_dast_extra_origin(project.dast_extra_origin),
                    dast_seed["metadata"].get("latest_push_commit"))
                dast_seed["metadata"]["auth_context_key"] = context_key
                dast_seed["metadata"]["auth_identity_key"] = _dast_auth_context_key(
                    project.id, dast_auth, None, validate_dast_target(project.dast_target_url),
                    validate_dast_extra_origin(project.dast_extra_origin), None)
                active_seed = _dast_active_guidance(
                    session, project.id, validate_dast_target(project.dast_target_url),
                    validate_dast_extra_origin(project.dast_extra_origin),
                    project.repository_generation, scan_run.dast_target_snapshot or project.dast_target_url,
                    scan_preset, context_key=context_key,
                    allowed_seed_urls=dast_seed.get("eligible_urls", []),
                ) if scan_profile == "active" else {"urls": None, "metadata": {}}
            except ScannerError:
                # A stale inventory must never block a newly authorized scan.
                active_seed = {"urls": [], "metadata": {
                    "mode": "full_scope" if scan_preset == "deep" else "no_new_eligible_routes"}}
            scanner_runs = (("zap", lambda: run_zap_scan(
                project.dast_target_url, scan_profile, dast_auth, scan_preset,
                target_type, api_definition_url, web_discovery,
                bool(preflight.get("checks", {}).get("target", {}).get("client_spider_hint") or
                     dast_seed["metadata"].get("architecture_client_spider_hint")),
                extra_origin=project.dast_extra_origin, seed_urls=dast_seed["urls"],
                seed_guidance=dast_seed["metadata"], active_guidance=active_seed["metadata"],
                active_route_urls=active_seed["urls"])),)
        else:
            changed = scan_run.scan_mode == "changed"
            includes = scan_run.code_scan_include_paths
            if includes is None and not changed:
                includes = project.code_scan_include_paths
            scan_targets, exclude_patterns = resolve_code_scan_scope(
                repo_path, includes,
                scan_run.code_scan_exclude_paths if scan_run.code_scan_exclude_paths is not None else project.code_scan_exclude_paths,
                changed=changed,
            )
            include_tests_snapshot = scan_run.code_scan_include_tests
            include_tests = None if include_tests_snapshot is None else bool(include_tests_snapshot)
            initial_file_count = initial_repository_count(repo_path)
            scanner_runs = (
                ("bandit", lambda: run_bandit(repo_path, scan_targets, exclude_patterns, include_tests)),
                ("semgrep", lambda: run_semgrep(repo_path, scan_targets, exclude_patterns, include_tests)),
                # Full SCA reads dependency manifests across the clone.
                # An incremental scan must not report vulnerabilities from an
                # unchanged manifest/lockfile elsewhere in the clone.
                ("osv-scanner", lambda: run_osv_scanner(
                    repo_path, scan_targets if changed else None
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
        pending_discovery = None
        pending_tool = None
        pending_findings = []
        for tool_name, scanner in scanner_runs:
            if stop_requested():
                stopped = True
                break
            tool_run = ScanToolRun(scan_run_id=scan_run.id, tool=tool_name, status="running")
            session.add(tool_run)
            session.commit()
            if scan_scope == "dast":
                pending_tool = tool_run
                tool_run = SimpleNamespace(status="running", error_message=None, finding_count=0)
            stop_token = _scan_stop_check.set(stop_requested)
            life_token = _job_lifetime.set(lifetime if tool_name == "zap" else None)
            try:
                if tool_name == "zap":
                    lifetime.mark("preflight_started")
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
                                                        extra_origin=project.dast_extra_origin, profile=scan_profile)
                    preflight_seconds = round(time.monotonic() - preflight_started, 2)
                    lifetime.mark("preflight_finished")
                    if requested_stop_status() not in {"running", "stopping", "cancelling"}:
                        session.rollback()
                        return scan_run
                    if stop_requested():
                        raise ScanStopped()
                    scan_run.task_timing_json = lifetime.snapshot()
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
                    if (target_type == "auto" or scan_profile == "baseline") and dast_auth and preflight.get("auth_status") != "preflight_verified":
                        raise ScannerError("Chưa xác minh được đăng nhập. Mở 'Kiểm tra trước khi quét' để xem bước chưa thành công; không thể kết luận chỉ dựa vào thông báo này là sai mật khẩu.")
                if stop_requested():
                    raise ScanStopped()
                if tool_name == "zap":
                    lifetime.mark("preparation_finished")
                    if lifetime.stop_due(session, job_project_id, job_run_id, closing=True):
                        raise ScanStopped()
                lifetime.mark("tool_started")
                scan_started = time.monotonic()
                findings = scanner()
                scan_seconds = round(time.monotonic() - scan_started, 2)
                if scan_scope == "dast":
                    lifetime.mark("tool_finished")
                    if getattr(findings, "timed_out", False):
                        scan_run.task_end_reason = "tool_timeout"
                        failures.append("Công cụ hết thời gian chờ.")
                        stopped = True
                    else:
                        stopped = stop_requested() or getattr(findings, "stopped", False)
                    if requested_stop_status() not in {"running", "stopping", "cancelling"}:
                        session.rollback()
                        return scan_run
                if tool_name == "zap" and getattr(findings, "discovery", None) is not None:
                    findings.discovery["preflight_wall_seconds"] = preflight_seconds
                    findings.discovery["preflight_reused"] = preflight_reused
                    if preflight_source_run_id is not None:
                        findings.discovery["preflight_source_run_id"] = preflight_source_run_id
                    findings.discovery["scanner_wall_seconds"] = scan_seconds
                    pending_discovery = json.dumps(findings.discovery, ensure_ascii=False)
                    dast_discovery_for_inventory = findings.discovery
                if scan_scope == "code" and getattr(findings, "evidence", None) is not None:
                    code_tool_evidence[tool_name] = findings.evidence
                all_raw_findings.extend(findings)
                tool_run.status = ("not_applicable" if getattr(findings, "not_applicable", False) else
                                   "stopped" if stopped or getattr(findings, "stopped", False) else "completed")
                if tool_run.status == "not_applicable":
                    # Keep unsupported-tool reasons visible.
                    tool_run.error_message = str(getattr(findings, "note", "Không áp dụng cho repository này."))[:900]
                if getattr(findings, "timed_out", False):
                    tool_run.status = "stopped" if findings else "failed"
                    tool_run.error_message = "Công cụ hết thời gian chờ."
                elif tool_run.status == "stopped":
                    stopped = True
                    tool_run.error_message = "Đã dừng; kết quả chỉ phản ánh những cảnh báo ZAP đã ghi nhận."
                tool_run.finding_count = len(findings)
            except ScanStopped as error:
                stopped = True
                tool_run.status = "stopped"
                tool_run.error_message = str(error) or "Đã dừng trước khi công cụ xuất kết quả; không có dữ liệu tạm từ công cụ này."
            except ScanStopUnconfirmed as error:
                lifetime.mark("stop_unconfirmed")
                stop_unconfirmed = True
                scan_run.task_end_reason = "unconfirmed"
                tool_run.status = "failed"
                message = summarize_dast_failure(error) if tool_name == "zap" else str(error)
                tool_run.error_message = message
                failures.append(f"{tool_name}: {message}")
            except (ScannerError, subprocess.TimeoutExpired, TimeoutError) as error:
                tool_run.status = "failed"
                if (tool_name == "zap" and not isinstance(error, InvalidScanReport)
                        and "tool_timeout" not in lifetime.events
                        and lifetime.work_remaining() == 0 and stop_requested()):
                    stopped = True
                    tool_run.status = "stopped"
                    message = "Đã dừng trong bước kiểm tra điều kiện quét." if "tool_started" not in lifetime.events else "Đã dừng công cụ."
                elif isinstance(error, InvalidScanReport):
                    scan_run.task_end_reason = "invalid_report"
                    message = str(error)
                elif is_timeout(error):
                    lifetime.mark("tool_timeout")
                    scan_run.task_end_reason = "tool_timeout"
                    message = "Công cụ hết thời gian chờ."
                else:
                    if tool_name == "zap":
                        scan_run.task_end_reason = "execution_error"
                    message = summarize_dast_failure(error) if tool_name == "zap" else str(error)
                tool_run.error_message = message
                failures.append(f"{tool_name}: {message}")
            finally:
                _scan_stop_check.reset(stop_token)
                _job_lifetime.reset(life_token)
                if scan_scope == "dast" and requested_stop_status() not in {"running", "stopping", "cancelling"}:
                    session.rollback()
                elif scan_scope == "dast":
                    lifetime.mark("tool_finished" if "tool_started" in lifetime.events else "preflight_finished")
                    lifetime.mark("preparation_finished")
                    tool_run.finished_at = datetime.now(timezone.utc)
                else:
                    tool_run.finished_at = datetime.now(timezone.utc)
                    session.commit()
            if scan_scope == "dast" and requested_stop_status() not in {"running", "stopping", "cancelling"}:
                return scan_run
            if stop_unconfirmed or (scan_scope == "dast" and failures):
                break
            if stopped or requested_stop_status() in {"stopping", "cancelling"}:
                stopped = True
                break

        if scan_scope == "code" and requested_stop_status() != "cancelling":
            inventory = build_inventory(
                repo_path, code_tool_evidence, scan_targets, exclude_patterns,
                include_tests=include_tests,
            )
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

        if scan_scope == "dast" and not persist_phase("processing_started"):
            return scan_run

        # Deduplicate one run and carry forward human triage.
        prior_findings = (session.query(Finding).join(ScanRun)
                          .filter(ScanRun.project_id == project.id,
                                  ScanRun.scan_scope == scan_scope,
                                  ScanRun.repository_generation == scan_run.repository_generation,
                                  Finding.scan_run_id != scan_run.id)
                          .order_by(ScanRun.created_at.desc()).all())
        # Do not transfer workflow state between DAST profiles.
        if scan_scope == "dast":
            from services.finding_verification import _same_dast_configuration
            candidate = SimpleNamespace(dast_discovery_json=pending_discovery, **{
                attr: getattr(scan_run, attr) for attr in ("scan_profile", "dast_target_snapshot",
                "dast_target_type", "dast_web_discovery", "dast_scan_preset", "dast_preflight_json")})
            prior_runs = {f.scan_run_id: f.scan_run for f in prior_findings}
            matching = {key for key, run in prior_runs.items()
                        if run.scan_profile == scan_profile and _same_dast_configuration(run, candidate)}
            prior_findings = [f for f in prior_findings if f.scan_run_id in matching]
        prior_by_fingerprint = {}
        prior_base_fingerprints = {}
        prior_by_base = {}
        for prior in prior_findings:
            prior_by_fingerprint.setdefault(prior.fingerprint, prior)
            base = stored_sast_fingerprint(prior) if scan_scope == "code" else None
            if base:
                prior_base_fingerprints.setdefault((prior.scan_run_id, base), set()).add(prior.fingerprint)
                prior_by_base.setdefault(base, prior)
        code_fingerprints = (sast_occurrence_fingerprints(all_raw_findings)
                             if scan_scope == "code" else None)
        repeated_bases = set()
        if code_fingerprints is not None:
            identities = {}
            for item, fingerprint in zip(all_raw_findings, code_fingerprints):
                if item.get("tool") in {"semgrep", "bandit"}:
                    identities.setdefault(sast_fingerprint(item), set()).add(fingerprint)
            repeated_bases = {base for base, values in identities.items() if len(values) > 1}
        reobserved_pending_verifications = []
        # Keep ZAP instances; group approved semantic duplicates only.
        zap_instances = {}
        zap_affected_urls = {}
        zap_alerts = {}
        zap_fingerprints = []
        for item in all_raw_findings:
            if item.get("tool") == "zap":
                fp = _finding_fingerprint(item)
                zap_fingerprints.append(fp)
                zap_instances.setdefault(fp, []).append(item.get("raw", {}).get("instance", {}))
                zap_affected_urls.setdefault(fp, set()).add(item.get("file_path") or "")
                alert = item.get("raw", {}).get("alert")
                if isinstance(alert, dict):
                    alert_key = json.dumps(alert, ensure_ascii=False, sort_keys=True)
                    zap_alerts.setdefault(fp, {}).setdefault(alert_key, alert)

        fingerprints = code_fingerprints
        if fingerprints is None:
            fingerprints = (zap_fingerprints if len(zap_fingerprints) == len(all_raw_findings)
                            else [_finding_fingerprint(item) for item in all_raw_findings])
        for item_index in _preferred_duplicate_indices(all_raw_findings, fingerprints):
            if scan_scope == "dast" and len(pending_findings) % 256 == 0:
                if lifetime.expired():
                    lifetime.mark("limit_during_processing")
                if requested_stop_status() == "cancelling":
                    pending_findings.clear()
                    break
            item = all_raw_findings[item_index]
            snippet = extract_snippet(repo_path, item["file_path"], item["line_number"]) if repo_path else None

            # Stable identity for later comparison.
            fingerprint = fingerprints[item_index]
            prior = prior_by_fingerprint.get(fingerprint)
            if (prior and scan_scope == "code" and item.get("tool") in {"semgrep", "bandit"}
                    and (sast_fingerprint(item) in repeated_bases
                         or len(prior_base_fingerprints.get((prior.scan_run_id, sast_fingerprint(item)), ())) > 1
                         or stored_sast_fingerprint(prior) != prior.fingerprint)
                    and (not scan_run.commit_hash or prior.scan_run.commit_hash != scan_run.commit_hash)):
                prior = None
            if not prior and item.get("tool") == "bandit" and fingerprint not in repeated_bases:
                legacy = prior_by_base.get(fingerprint)
                if (legacy and legacy.fingerprint == stored_sast_fingerprint(legacy, legacy_bandit=True)
                        and len(prior_base_fingerprints.get((legacy.scan_run_id, fingerprint), ())) == 1):
                    prior = legacy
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
                raw = dict(raw, related_instances=zap_instances[fingerprint],
                           related_instance_count=len(zap_instances[fingerprint]),
                           related_instances_truncated=False)
                if len(zap_alerts.get(fingerprint, {})) > 1:
                    raw["related_alerts"] = list(zap_alerts[fingerprint].values())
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
            )
            if scan_scope == "dast":
                pending_findings.append(finding)
            else:
                session.add(finding)

        if scan_scope == "dast":
            lifetime.mark("processing_finished")
            if lifetime.expired() and not stopped and not failures:
                lifetime.mark("limit_during_processing")
            if not persist_phase("saving_started"):
                return scan_run
            if pending_tool is not None:
                pending_tool.status = tool_run.status
                pending_tool.error_message = tool_run.error_message
                pending_tool.finding_count = tool_run.finding_count
                pending_tool.finished_at = tool_run.finished_at
                tool_run = pending_tool
            scan_run.dast_discovery_json = pending_discovery
            session.add_all(pending_findings)

        # Compare-and-set preserves late stop requests.
        session.flush()
        finished = datetime.now(timezone.utc)
        current_state = requested_stop_status()
        if current_state not in {"running", "stopping", "cancelling"}:
            session.rollback()
            return scan_run
        cancelling = current_state == "cancelling"
        if (scan_scope == "dast" and current_state == "running" and not stopped
                and not failures and lifetime.expired()):
            # Do not call stop_due here: its commit would publish the staged evidence.
            if "limit_during_processing" not in lifetime.events:
                lifetime.mark("limit_during_save")
            scan_run.task_end_reason = "task_limit"
            stopped = lifetime.reached = True
        if scan_scope == "dast" and (stopped or current_state != "running"):
            if pending_tool and tool_run.status == "completed":
                tool_run.status = "stopped"
            if not stop_unconfirmed and (cancelling or (current_state == "stopping" and not lifetime.reached)):
                scan_run.task_end_reason = None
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
        # Keep evidence in the outer transaction. Only a timely completion can publish
        # the inventory, workflow transitions and notifications in this savepoint.
        completion = (session.begin_nested() if scan_scope == "dast" and lifetime.limit
                      and current_state == "running" and not stopped and not failures else None)
        updated = 0 if stopped or stop_unconfirmed else (session.query(ScanRun).filter(ScanRun.id == scan_run.id, ScanRun.status == "running")
            .update({ScanRun.status: final_status, ScanRun.finished_at: finished, ScanRun.error_message: details},
                    synchronize_session=False))
        if not updated:
            timed_stop = lifetime.reached and not cancelling and not stop_unconfirmed
            tool_timeout = scan_scope == "dast" and scan_run.task_end_reason == "tool_timeout"
            stop_status = ("failed" if stop_unconfirmed else "cancelled" if cancelling else
                           "partial" if (timed_stop or tool_timeout) and all_raw_findings else
                           "failed" if tool_timeout else "stopped")
            message = ("Chưa xác nhận được công cụ đã dừng." if stop_unconfirmed else
                       "Đã hủy theo yêu cầu; kết quả của lượt này không được lưu." if cancelling else
                       "Công cụ hết thời gian chờ. Chỉ giữ kết quả đã nhận." if tool_timeout else
                       "Đã dừng để dành thời gian lưu kết quả." if timed_stop and scan_run.task_end_reason == "closing_budget" else
                       "Đã đạt mốc dừng tác vụ. Chỉ giữ kết quả đã nhận." if timed_stop else
                       "Đã dừng theo yêu cầu; kết quả chưa đầy đủ. Chỉ giữ dữ liệu các công cụ đã trả về.")
            if failures and not (stop_unconfirmed or cancelling or tool_timeout):
                message += " Lỗi công cụ: " + "; ".join(failures)
            saved = session.query(ScanRun).filter(
                ScanRun.id == job_run_id, ScanRun.project_id == job_project_id,
                ScanRun.status.in_(["running", "stopping", "cancelling"]),
            ).update({ScanRun.status: stop_status, ScanRun.finished_at: finished, ScanRun.error_message: message},
                     synchronize_session=False)
            if not saved:
                session.rollback()
                return scan_run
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
        if not cancelling and not stop_unconfirmed and (scan_scope != "dast" or (updated and final_status == "completed")):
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
                        scan_run.id, project.repository_generation, lifetime.expired,
                    )
                    # Inventory records observations, not full coverage.
                    guidance = dast_discovery_for_inventory.get("scan_guidance")
                    if isinstance(guidance, dict) and not lifetime.expired():
                        after_inventory = endpoint_inventory_summary(
                            session, project.id, project.repository_generation,
                        )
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
        if scan_scope == "dast":
            lifetime.mark("save_prepared")
            scan_run.task_timing_json = lifetime.snapshot()
            scan_run.finished_at = datetime.now(timezone.utc)
            if completion is not None:
                session.flush()
                if lifetime.expired():
                    completion.rollback()
                    lifetime.mark("limit_during_save")
                    saved = session.query(ScanRun).filter_by(
                        id=job_run_id, project_id=job_project_id, status="running"
                    ).update({
                        ScanRun.status: "partial" if pending_findings else "stopped",
                        ScanRun.task_end_reason: "task_limit",
                        ScanRun.error_message: "Đã đạt mốc dừng tác vụ. Chỉ giữ kết quả đã nhận.",
                    }, synchronize_session=False)
                    if saved != 1:
                        session.rollback()
                        return scan_run
                    if pending_tool:
                        tool_run.status = "stopped"
                    scan_run.task_timing_json = lifetime.snapshot()
                    scan_run.finished_at = datetime.now(timezone.utc)
                else:
                    completion.commit()
        session.commit()
        if scan_scope == "dast":
            # The database has acknowledged the result. Only the timing is best effort.
            lifetime.mark("results_ready")
            if lifetime.expired() and not lifetime.reached and "limit_during_save" not in lifetime.events:
                lifetime.mark("ack_after_target")
            try:
                session.query(ScanRun).filter(
                    ScanRun.id == job_run_id, ScanRun.project_id == job_project_id,
                    ScanRun.status.in_(("completed", "failed", "partial", "stopped", "cancelled")),
                    ScanRun.finished_at.isnot(None),
                ).update({ScanRun.task_timing_json: lifetime.snapshot()}, synchronize_session=False)
                session.commit()
            except SQLAlchemyError:
                session.rollback()
        session.expire(scan_run)
    finally:
        if repo_path:
            cleanup_repo(repo_path)

    return scan_run
