import json
import os
import shutil
import subprocess
import tempfile
import hashlib
import ipaddress
import re
import shlex
import time
import xml.etree.ElementTree as ET
import requests
from urllib.parse import quote_plus, urlparse, urlsplit, urlunsplit, parse_qsl, unquote
from datetime import datetime, timezone, timedelta

from models import ScanRun, ScanToolRun, Finding
from code_context import extract_snippet
from secrets_store import decrypt_secret
from dast_preflight import probe_docker_urls, probe_openapi_spec
from route_inventory import collect_route_candidates
from severity_evidence import osv_severity
from scan_inventory import ScannerFindings, scanner_evidence, build_inventory


# ---------------------------------------------------------------------------
# Bước 1: clone repo về thư mục tạm
# ---------------------------------------------------------------------------
def clone_repo(repo_url: str, token: str = None) -> str:
    """
    Clone repo về 1 thư mục tạm, trả về đường dẫn thư mục đó.
    Dùng --depth 1 (shallow clone) vì chỉ cần code mới nhất để scan,
    không cần lịch sử commit đầy đủ -> nhanh hơn nhiều với repo lớn.

    Nếu có token (PAT), chèn vào URL theo chuẩn Git để clone repo private:
        https://<token>@github.com/user/repo.git
    """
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

    return tmp_dir


def cleanup_repo(repo_path: str):
    """Xoá thư mục tạm sau khi quét xong - không giữ code người dùng lâu dài."""
    shutil.rmtree(repo_path, ignore_errors=True)


# ---------------------------------------------------------------------------
# Bước 2: chạy từng tool, mỗi hàm trả về list[dict] đã chuẩn hoá chung 1 dạng:
#   {"tool", "severity", "title", "file_path", "line_number", "rule_id", "raw"}
# severity đã chuẩn hoá về: "critical" | "high" | "medium" | "low"
# ---------------------------------------------------------------------------
class ScannerError(RuntimeError):
    """A scanner could not produce trustworthy JSON output."""


def _bounded_env_int(name: str, default: int, minimum: int, maximum: int) -> int:
    """Read a safe integer tuning value without letting env input break scans."""
    try:
        return max(minimum, min(maximum, int(os.environ.get(name, str(default)))))
    except ValueError:
        return default


def ensure_docker_available() -> None:
    """Fail fast when Docker Desktop's Linux engine is unavailable.

    Without this preflight a ZAP subprocess can appear to run for several
    minutes before Docker reports an engine/pipe error, which is confusing for
    users and leaves a failed scan with no useful diagnosis.
    """
    try:
        result = subprocess.run(
            ["docker", "info", "--format", "{{.ServerVersion}}"],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=20,
        )
    except FileNotFoundError as error:
        raise ScannerError("Không tìm thấy Docker CLI. Hãy cài và mở Docker Desktop.") from error
    except subprocess.TimeoutExpired as error:
        raise ScannerError("Docker Desktop không phản hồi. Hãy restart Docker Desktop rồi thử lại.") from error
    if result.returncode != 0 or not result.stdout.strip():
        raise ScannerError(
            "Docker Desktop Linux Engine chưa sẵn sàng. Hãy restart Docker Desktop, "
            "sau đó chạy 'docker run --rm hello-world' trước khi quét DAST."
        )


def _run_json_command(command: list[str], tool_name: str, timeout: int) -> dict:
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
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
        # A few Bandit/package combinations emit a one-line warning before the
        # requested JSON document.  Preserve a valid report rather than mark
        # the whole Code Scan partial merely because of that harmless prefix.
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


DEFAULT_CODE_SCAN_EXCLUDES = "node_modules,dist,build,.git,coverage,.venv,venv"


def _split_scan_paths(value: str | None) -> list[str]:
    return [item.strip().replace("\\", "/") for item in re.split(r"[,\n\r]+", value or "") if item.strip()]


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
    try:
        command = ["bandit", "-r", *(scan_targets or [repo_path]), "-f", "json"]
        if exclude_patterns:
            command.extend(["-x", ",".join(exclude_patterns)])
        data = _run_json_command(command, "Bandit", 300)
        # Bandit trả exit code khác 0 khi CÓ finding - vẫn phải đọc stdout
    except ScannerError:
        raise

    severity_map = {"HIGH": "high", "MEDIUM": "medium", "LOW": "low"}
    findings = ScannerFindings()
    findings.evidence = scanner_evidence("bandit", data, repo_path)
    for item in data.get("results", []):
        rel_path = os.path.relpath(item["filename"], repo_path)
        findings.append({
            "tool": "bandit",
            "severity": severity_map.get(item.get("issue_severity"), "unknown"),
            "title": item.get("issue_text", "Bandit finding"),
            "file_path": rel_path,
            "line_number": item.get("line_number"),
            "rule_id": item.get("test_id"),
            "raw": item,
        })
    return findings


def run_semgrep(repo_path: str, scan_targets: list[str] | None = None,
                exclude_patterns: list[str] | None = None) -> list[dict]:
    command = ["semgrep", "--config=auto", "--json"]
    for pattern in exclude_patterns or []:
        command.append(f"--exclude={pattern}")
    command.extend(scan_targets or [repo_path])
    data = _run_json_command(command, "Semgrep", 300)

    # Semgrep dùng "ERROR"/"WARNING"/"INFO", không phải Critical/High/Medium/Low
    # trực tiếp -> quy đổi sang thang chung của hệ thống
    severity_map = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}
    findings = ScannerFindings()
    findings.evidence = scanner_evidence("semgrep", data, repo_path)
    for item in data.get("results", []):
        rel_path = os.path.relpath(item["path"], repo_path)
        sev_raw = item.get("extra", {}).get("severity")
        findings.append({
            "tool": "semgrep",
            "severity": severity_map.get(sev_raw, "unknown"),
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


def run_osv_scanner(repo_path: str) -> list[dict]:
    data = _run_json_command(["osv-scanner", "--format", "json", "-r", repo_path], "OSV-Scanner", 180)

    findings = ScannerFindings()
    findings.evidence = scanner_evidence("osv-scanner", data, repo_path)
    for source_entry in data.get("results", []):
        source_file = source_entry["source"]["path"]
        source_path = os.path.relpath(source_file, repo_path)
        for pkg in source_entry.get("packages", []):
            pkg_name = pkg["package"]["name"]
            pkg_version = pkg["package"]["version"]

            # Lấy CVSS cao nhất trong các group để quyết định severity
            severity = osv_severity(pkg)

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
    if parsed.hostname in {"localhost", "127.0.0.1", "::1"}:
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
        return normalized
    if address.is_loopback and allow_private:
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
        raise ScannerError("Không thể kiểm tra kết nối trong Docker/ZAP. Kiểm tra Docker và image ZAP.") from error
    # The request uses no credentials: reaching the login page is NOT proof of authentication.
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
                        "api_jwt": _verify_api_login}.get(auth.get("mode"))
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
    user_field = auth.get("username_field") or "email"
    password_field = auth.get("password_field") or "password"
    request_data = f"{quote_plus(user_field)}=%7B%25username%25%7D&{quote_plus(password_field)}=%7B%25password%25%7D"
    # ZAP refreshes an anti-CSRF token only when the field is present in the
    # login POST body.  The placeholder is replaced from the login page; it is
    # never a real token and is not persisted.  Leave csrf_field blank for a
    # login form that has no CSRF input.
    csrf_field = (auth.get("csrf_field") or "").strip()
    if csrf_field:
        request_data += f"&{quote_plus(csrf_field)}=sentriai-csrf-placeholder"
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
    """Authenticate with a JSON API and return a header for ZAP's replacer.

    The credential values are intentionally never persisted or written to scan
    diagnostics.  The request occurs in the worker process, then the token is
    only passed to the short-lived ZAP container command.
    """
    try:
        response = requests.post(
            auth["login_url"],
            json={auth["username_field"]: auth["username"],
                  auth["password_field"]: auth["password"]},
            timeout=20,
            allow_redirects=False,
        )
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
    # ZAP's packaged scripts accept these settings through one ``-z`` argument.
    # Values must contain no shell quoting because subprocess receives argv.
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
        # Java properties consumes backslashes and treats embedded newlines as
        # separate settings, so encode them instead of writing literal ones.
        value = value.replace("\\", "\\\\").replace("\r", "\\r").replace("\n", "\\n")
        lines.append(f"{key}={value}")
    with open(path, "w", encoding="utf-8") as config_file:
        config_file.write("\n".join(lines) + "\n")
    return path


def _redact_scan_diagnostic(value: str) -> str:
    """Remove JWT-shaped values before a scanner diagnostic reaches SQLite/UI."""
    value = re.sub(r"eyJ[a-zA-Z0-9_-]+(?:\.[a-zA-Z0-9_-]+){2}", "[REDACTED_JWT]", value)
    # ZAP evidence can contain complete HTTP headers, including opaque (non-JWT)
    # tokens and cookies. Do not retain their values in findings or diagnostics.
    value = re.sub(r"(?im)^(\s*(?:authorization|proxy-authorization|cookie|set-cookie|x-api-key)\s*:)\s*[^\r\n]*",
                   r"\1 [REDACTED]", value)
    value = re.sub(r"(?i)([?&](?:token|access_token|refresh_token|api_key|apikey|password)=)[^&\s\"'<>]*",
                   r"\1[REDACTED]", value)
    value = re.sub(r'(?i)("(?:token|access_?token|refresh_?token|password|api_?key)"\s*:\s*")'
                   r'(?:[^"\\]|\\.)*(")', r'\1[REDACTED]\2', value)
    return value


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
    # These are bounded *budgets*, not promised completion times. Docker/ZAP
    # start-up and a slow target can still add a small amount of overhead.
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
                          # Defence in depth only: a GET or an unrelated path
                          # can still modify state, and browser code may issue
                          # requests independently of the spider's scope.
                          "excludePaths": [r"(?i).*/(?:logout|log-out|signout|sign-out|delete|remove|reset|disable)(?:/.*|\?.*)?$"]}],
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
            # HAR exists only in the temporary scan directory. We persist only
            # sanitized method/path summaries; never request bodies or headers.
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
        # A backend origin belongs in scope, but is not necessarily a web
        # page: GET / may return 404 even when its API endpoints work. Keep
        # it as an inclusion pattern, not an additional spider start URL.
        context["includePaths"].append(_dast_scope_regex(extra_origin))
        # One scan across the context has one total time budget, not one per origin.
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
                          auth=None, openapi_document=None, client_hint=False, extra_origin=None):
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
    client["parameters"]["runOnlyIfModern"] = not (client_hint or (auth and auth.get("mode") == "browser"))
    if auth and auth.get("mode") == "browser":
        # A traditional spider configured with browser auth can stall or kill
        # the subsequent browser crawl. Use the browser-based crawl directly.
        plan["jobs"] = [job for job in plan["jobs"] if job["type"] != "spider"]
        # AJAX Spider supports an explicit element allowlist. Unlike Client
        # Spider, it can be configured not to click buttons or inputs.
        index = next(i for i, job in enumerate(plan["jobs"]) if job["type"] == "spiderClient")
        plan["jobs"][index] = {"type": "spiderAjax", "parameters": {
            "context": "SentriAI", "user": "sentriai-test-user", "url": target,
            "maxDuration": spider_minutes, "maxCrawlDepth": 5, "numberOfBrowsers": 1,
            "browserId": "firefox-headless", "scopeCheck": "Strict", "inScopeOnly": True,
            "clickDefaultElems": False, "elements": ["a"], "randomInputs": False,
            "logoutAvoidance": True}}
        # Ensure the landing page is observed by ZAP's passive scanner even
        # when the authenticated browser crawl does not record that response.
        # This is an ordinary in-scope GET, not a substitute for crawling or
        # a guarantee that authenticated responses have been scanned.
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
    # Verify the ZAP user in the same session immediately before an active scan.
    # This checks this request, not every request or the full scan duration.
    if profile == "active" and auth and auth.get("mode") == "browser" and auth.get("verify_url"):
        plan["env"]["parameters"]["failOnWarning"] = True
        active_index = next(i for i, job in enumerate(plan["jobs"]) if job["type"] == "activeScan")
        plan["jobs"].insert(active_index, {"type": "requestor", "parameters": {"user": "sentriai-test-user"},
            "requests": [{"url": auth["verify_url"], "method": "GET", "responseCode": 200}]})
        if extra_origin:
            # ZAP applies user session headers after Replacer during active
            # scans, which leaks Authorization to every context origin. Replay
            # discovered messages without forcing a user; it may reduce auth
            # coverage and must never be presented as fully authenticated.
            next(job for job in plan["jobs"] if job["type"] == "activeScan")["parameters"].pop("user", None)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(plan, handle, ensure_ascii=False, indent=2)
    return path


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
            image = os.environ.get("ZAP_DOCKER_IMAGE", "ghcr.io/zaproxy/zaproxy:stable")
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
    body = (f"{quote_plus(auth.get('username_field') or 'email')}={{%username%}}&"
            f"{quote_plus(auth.get('password_field') or 'password')}={{%password%}}")
    if auth.get("csrf_field"):
        body += f"&{quote_plus(auth['csrf_field'])}=sentriai-csrf-placeholder"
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
            image = os.environ.get("ZAP_DOCKER_IMAGE", "ghcr.io/zaproxy/zaproxy:stable")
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
            image = os.environ.get("ZAP_DOCKER_IMAGE", "ghcr.io/zaproxy/zaproxy:stable")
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


def _finding_fingerprint(item):
    if item.get("tool") != "zap":
        source = f"{item['tool']}:{item['file_path']}:{item['line_number']}:{item['rule_id']}"
    else:
        instance = item.get("raw", {}).get("instance", {})
        parts = urlsplit(item.get("file_path") or "")
        # Values and fragments change between scans and can contain secrets.
        keys = sorted({key for key, _ in parse_qsl(parts.query, keep_blank_values=True)})
        origin_path = urlunsplit((parts.scheme.lower(), parts.netloc.lower(), parts.path, "", ""))
        source = json.dumps(["zap-v2", str(item.get("rule_id") or ""),
            (instance.get("method") or "GET").upper(), origin_path,
            keys, instance.get("param") or ""], ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(source.encode("utf-8")).hexdigest()


def run_zap_scan(target_url: str, profile: str = "baseline", auth: dict | None = None,
                 scan_preset: str = "balanced", target_type: str = "web",
                 api_definition_url: str | None = None,
                 web_discovery: str = "traditional", client_hint: bool = False,
                 extra_origin: str | None = None) -> list[dict]:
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
        raise ScannerError("Client Spider hiện hỗ trợ không đăng nhập hoặc API JSON / JWT; Form POST dùng Traditional")
    if auth and auth.get("mode") == "browser" and target_type != "auto" and not (target_type == "web" and web_discovery == "client"):
        raise ScannerError("Đăng nhập trình duyệt chỉ hỗ trợ Web SPA · Client Spider")
    ensure_docker_available()
    target = validate_dast_target(target_url)
    extra = validate_dast_extra_origin(extra_origin)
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
    # The official image name used by current ZAP Docker documentation.  Keep
    # it configurable so an offline lab can pin a known-good local image.
    zap_image = os.environ.get("ZAP_DOCKER_IMAGE", "ghcr.io/zaproxy/zaproxy:stable")
    if target_type == "auto" and auth and auth.get("mode") == "browser":
        _ensure_zap_ajax_spider(zap_image)
    scan_script = ("zap-api-scan.py" if target_type == "openapi"
                   else ("zap-full-scan.py" if profile == "active" else "zap-baseline.py"))
    # Active mode uses Ajax Spider for modern SPAs such as OWASP Juice Shop.
    # ZAP's full scan has no active-scan limit by default, therefore cap both
    # the complete active phase and each rule so a web request always finishes.
    zap_config = []
    if profile == "active":
        # A full Active Scan plus Ajax Spider can take far longer than a demo
        # should.  Use the traditional spider by default; SPA crawling is an
        # explicit opt-in for a staging/lab scan where a longer wait is okay.
        preset = DAST_ACTIVE_PRESETS[scan_preset]
        # Environment variables remain an optional deploy-wide safety cap,
        # while the saved preset is the visible default selected in the UI.
        spider_minutes = _bounded_env_int("DAST_ACTIVE_SPIDER_MINUTES", preset["spider_minutes"], 1, 5)
        active_minutes = _bounded_env_int("DAST_ACTIVE_SCAN_MINUTES", preset["active_minutes"], 1, 15)
        # API Scan imports the OpenAPI definition, so spider/AJAX crawling is
        # unnecessary and is the main runtime saving for documented APIs.
        scan_options = ["-T", "5"] if target_type == "openapi" else ["-m", str(spider_minutes), "-T", "5"]
        # These are ZAP's scanner configuration keys. The previous
        # ``ascan.*`` names were ignored by the packaged full-scan script.
        zap_config.extend([
            f"-config scanner.maxScanDurationInMins={active_minutes}",
            "-config scanner.maxRuleDurationInMins=1",
        ])
        ajax_setting = os.environ.get("DAST_ACTIVE_AJAX_SPIDER")
        ajax_enabled = preset["ajax"] if ajax_setting is None else ajax_setting == "1"
        if ajax_enabled and target_type == "web":
            scan_options.insert(2, "-j")
        # The outer process timeout must cover crawling *and* active rules.
        # Otherwise a 10-minute active scan with a 3-minute Ajax Spider is
        # killed before its own configured limit can be reached.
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
    with tempfile.TemporaryDirectory(prefix="secpipe_zap_") as report_dir:
        report_path = os.path.join(report_dir, "report.json")
        auth_options = []
        browser_login_url = None
        form_login = None
        zap_auth_config = None
        docker_env_options = []
        docker_env = os.environ.copy()
        if auth:
            if auth.get("mode") == "api_jwt":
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
        # The packaged baseline/full scripts otherwise follow resources and
        # redirects to unrelated domains (CDNs, Google, Facebook, payment
        # gateways).  Give every traditional Web scan a same-origin context.
        # Form authentication already creates that scoped context itself.
        if target_type == "web" and web_discovery == "traditional" and not form_login:
            _write_zap_scope_context(report_dir, target)
            auth_options = ["-n", "/zap/wrk/scope.context"]
        config_tokens = [token for config in zap_config for token in ("-config", config.removeprefix("-config "))]
        if zap_auth_config:
            config_tokens.extend(["-configfile", zap_auth_config])
        zap_options = ["-z", shlex.join(config_tokens)] if config_tokens else []
        try:
            use_automation = target_type == "auto" or (target_type == "web" and (web_discovery == "client" or bool(form_login)))
            if use_automation:
                if target_type == "auto":
                    # Importing a spec with a narrower path scope could send
                    # generated operations outside that path. Skip it safely.
                    spec = (probe_openapi_spec(target, api_definition)
                            if profile == "active" and urlsplit(target).path in {"", "/"} else None)
                    prepared_auth = dict(auth) if auth else None
                    if prepared_auth and form_login:
                        prepared_auth["login_url"] = form_login
                    if prepared_auth and browser_login_url:
                        prepared_auth["login_url"] = browser_login_url
                        if prepared_auth.get("verify_url"):
                            prepared_auth["verify_url"] = validate_dast_target(prepared_auth["verify_url"])
                    plan_path = _write_auto_dast_plan(report_dir, target, spider_minutes, active_minutes,
                                                       profile, prepared_auth, spec.get("document") if spec else None,
                                                       client_hint=client_hint, extra_origin=extra)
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
                command = ["docker", "run", "--rm", *docker_env_options, "-v", f"{report_dir}:/zap/wrk:rw",
                           zap_image, "zap.sh", "-cmd", "-autorun", "/zap/wrk/automation-plan.json",
                           *config_args]
            else:
                scan_target = api_definition if target_type != "web" else target
                # A spec can advertise servers on another host. Explicitly force
                # its API operations to the user-authorized target origin.
                api_format_options = ["-f", target_type, "-O", target.rstrip("/")] if target_type != "web" else []
                command = ["docker", "run", "--rm", "-v", f"{report_dir}:/zap/wrk:rw",
                           zap_image, scan_script, "-t", scan_target, *api_format_options,
                            # Packaged ZAP scan scripts already run from
                            # ``/zap/wrk``. Passing an absolute filename makes
                            # some current images prepend that directory a
                            # second time (``/zap/wrk/zap/wrk/report.json``).
                            # Keep the report name relative to the mounted
                            # working directory instead.
                           "-J", "report.json", "-d", *auth_options, *scan_options, *zap_options]
            result = subprocess.run(command,
                           capture_output=True, text=True, encoding="utf-8",
                           errors="replace", timeout=timeout, env=docker_env)
        except subprocess.TimeoutExpired as error:
            raise ScannerError(
                f"ZAP vượt giới hạn {timeout // 60} phút cho toàn bộ tiến trình; "
                "kết quả chưa được lưu. Kiểm tra tài nguyên Docker, kết nối target hoặc thử chế độ ngắn hơn."
            ) from error
        except FileNotFoundError as error:
            raise ScannerError("Không tìm thấy Docker CLI; hãy cài hoặc khởi động Docker Desktop") from error
        # Different ZAP image/script versions occasionally prepend ``zap/wrk``
        # to a relative report name.  Accept only report.json below our own
        # temporary mount; never read an arbitrary path from scanner output.
        if not os.path.isfile(report_path):
            nested_reports = []
            for root, _directories, files in os.walk(report_dir):
                if "report.json" in files:
                    nested_reports.append(os.path.join(root, "report.json"))
            if nested_reports:
                report_path = nested_reports[0]
        if not os.path.isfile(report_path):
            # ZAP writes different parts of a packaged scan to stdout and
            # stderr.  Keeping only stderr hid the real Python/ZAP exception
            # behind harmless add-on startup lines.
            combined_output = "\n".join(part for part in (result.stdout, result.stderr) if part)
            relevant_lines = [line for line in combined_output.splitlines()
                              if any(marker in line.lower() for marker in
                                     ("error", "exception", "failed", "nosuchfile", "traceback"))]
            diagnostic_source = "\n".join(relevant_lines[-12:]) or combined_output
            diagnostic = _redact_scan_diagnostic(diagnostic_source.strip().replace("\n", " ")[-3500:])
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
        # Automation Framework uses a non-zero exit for plan errors. A report
        # file may still exist; do not label that incomplete plan completed.
        if use_automation and result.returncode:
            lines = [line for line in (result.stdout + "\n" + result.stderr).splitlines()
                     if any(mark in line.lower() for mark in ("error", "failed", "exception"))]
            diagnostic = _redact_scan_diagnostic(" ".join(lines[-5:])[-1800:])
            if auth:
                for secret in (auth.get("username"), auth.get("password"), locals().get("header_value")):
                    if secret:
                        diagnostic = diagnostic.replace(secret, "[REDACTED]")
            raise ScannerError(f"ZAP Automation Plan chưa hoàn thành (exit {result.returncode}): {diagnostic}")
        discovery = (_read_discovered_urls(os.path.join(report_dir, "discovered-urls.txt"), target, extra_origin=extra)
                     if use_automation else None)
        if target_type == "auto" and discovery is not None:
            discovery["requests"] = _read_discovered_requests(
                os.path.join(report_dir, "discovered-messages.har"), target, extra_origin=extra)
            discovery["strategy"] = "automatic"
            discovery["phase_seconds"] = _zap_phase_durations(result.stdout + "\n" + result.stderr)
            discovery["client_policy"] = ("browser_auth_or_hint" if browser_login_url or client_hint else "if_modern_detected")
            discovery["link_only_ajax"] = bool(browser_login_url)
            discovery["openapi_import_attempted"] = bool(profile == "active" and spec and spec.get("document"))
            discovery["openapi_version"] = spec.get("version") if spec else None
            discovery["openapi_probe_status"] = spec.get("status") if spec else None
            if discovery["openapi_import_attempted"]:
                discovery["openapi_job"] = _zap_openapi_import_summary(result.stdout + "\n" + result.stderr)
            discovery["verify_before_active"] = bool(profile == "active" and browser_login_url and auth.get("verify_url"))
            discovery["active_replay_without_forced_user"] = bool(profile == "active" and browser_login_url and extra)
        with open(report_path, encoding="utf-8") as report_file:
            report = json.load(report_file)
    severity = {"3": "high", "2": "medium", "1": "low", "0": "informational"}
    findings = ZapFindings()
    findings.discovery = discovery
    for site in report.get("site", []):
        for alert in site.get("alerts", []):
            for instance in alert.get("instances", []):
                instance_url = instance.get("uri", target_url)
                # Context scope above prevents off-target requests. Keep this
                # guard too so a malformed/legacy ZAP report can never add an
                # external domain to the project's findings.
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


# ---------------------------------------------------------------------------
# Bước 3: chạy toàn bộ pipeline cho 1 project, lưu kết quả vào DB
# ---------------------------------------------------------------------------
def run_full_scan(session, project, commit_hash: str = None, trigger: str = "manual",
                  scan_run: ScanRun | None = None, scan_scope: str = "code") -> ScanRun:
    """
    Hàm chính được gọi từ webhook hoặc nút "Quét ngay":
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
    # A background job records its requested profile at queue time. This keeps
    # its result correct even if the project setting is changed while it waits.
    scan_profile = (scan_run.scan_profile
                    if scan_run and scan_scope == "dast" and scan_run.scan_profile != "legacy"
                    else (project.dast_profile if scan_scope == "dast" else "code"))
    repo_path = None
    if scan_run is None:
        # Used by direct callers. Background callers create a queued run first
        # so the dashboard can show progress while cloning the repository.
        if scan_scope == "code":
            repo_path = clone_repo(project.repo_url, token=decrypt_secret(project.github_token_enc) or os.environ.get("GITHUB_TOKEN"))
        scan_run = ScanRun(
            project_id=project.id, commit_hash=commit_hash, trigger=trigger,
            created_at=datetime.now(timezone.utc), started_at=datetime.now(timezone.utc), status="running",
            scan_scope=scan_scope, scan_profile=scan_profile,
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
        scan_run.status = "running"
        scan_run.started_at = datetime.now(timezone.utc)
        scan_run.error_message = None
        session.commit()
        if scan_scope == "code":
            try:
                repo_path = clone_repo(project.repo_url, token=decrypt_secret(project.github_token_enc) or os.environ.get("GITHUB_TOKEN"))
            except Exception as error:
                scan_run.status = "failed"
                scan_run.finished_at = datetime.now(timezone.utc)
                scan_run.error_message = str(error)
                session.commit()
                raise

    try:
        all_raw_findings = []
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
                    "token_path": project.dast_auth_token_path or "token",
                    "header_name": project.dast_auth_header_name or "Authorization",
                    "header_prefix": project.dast_auth_header_prefix or "Bearer ",
                }
            scan_preset = (scan_run.dast_scan_preset or project.dast_scan_preset or "balanced")
            target_type = (scan_run.dast_target_type or project.dast_target_type or "web")
            api_definition_url = scan_run.dast_api_definition_url or project.dast_api_definition_url
            web_discovery = (scan_run.dast_web_discovery or project.dast_web_discovery or "traditional")
            scanner_runs = (("zap", lambda: run_zap_scan(
                project.dast_target_url, scan_profile, dast_auth, scan_preset,
                target_type, api_definition_url, web_discovery,
                bool(preflight.get("checks", {}).get("target", {}).get("client_spider_hint")),
                extra_origin=project.dast_extra_origin)),)
        else:
            scan_targets, exclude_patterns = resolve_code_scan_scope(
                repo_path,
                scan_run.code_scan_include_paths if scan_run.code_scan_include_paths is not None else project.code_scan_include_paths,
                scan_run.code_scan_exclude_paths if scan_run.code_scan_exclude_paths is not None else project.code_scan_exclude_paths,
            )
            scanner_runs = (
                ("bandit", lambda: run_bandit(repo_path, scan_targets, exclude_patterns)),
                ("semgrep", lambda: run_semgrep(repo_path, scan_targets, exclude_patterns)),
                # SCA intentionally reads the whole cloned repository so a vulnerable
                # manifest/lockfile is not missed merely because source scope is narrow.
                ("osv-scanner", lambda: run_osv_scanner(repo_path)),
            )
        failures = []
        code_tool_evidence = {}
        preflight_seconds = None
        for tool_name, scanner in scanner_runs:
            tool_run = ScanToolRun(scan_run_id=scan_run.id, tool=tool_name, status="running")
            session.add(tool_run)
            session.commit()
            try:
                if tool_name == "zap":
                    preflight_started = time.monotonic()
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
                scan_started = time.monotonic()
                findings = scanner()
                scan_seconds = round(time.monotonic() - scan_started, 2)
                if tool_name == "zap" and getattr(findings, "discovery", None) is not None:
                    findings.discovery["preflight_wall_seconds"] = preflight_seconds
                    findings.discovery["scanner_wall_seconds"] = scan_seconds
                    scan_run.dast_discovery_json = json.dumps(findings.discovery, ensure_ascii=False)
                if scan_scope == "code" and getattr(findings, "evidence", None) is not None:
                    code_tool_evidence[tool_name] = findings.evidence
                all_raw_findings.extend(findings)
                tool_run.status = "completed"
                tool_run.finding_count = len(findings)
            except ScannerError as error:
                tool_run.status = "failed"
                tool_run.error_message = str(error)
                failures.append(f"{tool_name}: {error}")
            finally:
                tool_run.finished_at = datetime.now(timezone.utc)
                session.commit()

        if scan_scope == "code":
            inventory = build_inventory(repo_path, code_tool_evidence, scan_targets, exclude_patterns)
            inventory["routes"] = collect_route_candidates(repo_path)
            scan_run.code_coverage_json = json.dumps(inventory, ensure_ascii=False)
            session.commit()

        # Do not create duplicate rows when a scanner reports the same rule and
        # location more than once in one run. Across runs, carry forward the
        # human triage fields for the same stable fingerprint.
        prior_findings = (session.query(Finding).join(ScanRun)
                          .filter(ScanRun.project_id == project.id,
                                  ScanRun.scan_scope == scan_scope,
                                  Finding.scan_run_id != scan_run.id)
                          .order_by(ScanRun.created_at.desc()).all())
        # Baseline and Active DAST are separate evidence streams. Do not
        # transfer workflow state between them merely because ZAP reports the
        # same fingerprint; the UI shows that relationship explicitly.
        if scan_scope == "dast":
            prior_findings = [finding for finding in prior_findings
                              if finding.scan_run.scan_profile == scan_profile
                              and finding.scan_run.dast_target_snapshot == scan_run.dast_target_snapshot
                              and finding.scan_run.dast_target_type == scan_run.dast_target_type]
        prior_by_fingerprint = {}
        for prior in prior_findings:
            prior_by_fingerprint.setdefault(prior.fingerprint, prior)
        seen_fingerprints = set()
        # Keep the original ZAP instance plus related duplicate evidence. Do not
        # merge different methods, parameters, rules or URL paths into one issue.
        zap_instances = {}
        for item in all_raw_findings:
            if item.get("tool") == "zap":
                fp = _finding_fingerprint(item)
                zap_instances.setdefault(fp, []).append(item.get("raw", {}).get("instance", {}))

        for item in all_raw_findings:
            snippet = extract_snippet(repo_path, item["file_path"], item["line_number"]) if repo_path else None

            # fingerprint ổn định để logic diff nhận ra finding này ở lần quét sau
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
            carried_status = prior.status if prior and prior.status in {"in_progress", "ignored"} else "new"

            raw = item["raw"]
            if item.get("tool") == "zap" and len(zap_instances[fingerprint]) > 1:
                raw = dict(raw, related_instances=zap_instances[fingerprint][:100],
                           related_instance_count=len(zap_instances[fingerprint]),
                           related_instances_truncated=len(zap_instances[fingerprint]) > 100)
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
                code_snippet=snippet,
                fingerprint=fingerprint,
                occurrence_state="existing" if prior else "new",
                assignee_user_id=prior.assignee_user_id if prior else None,
                due_at=due_at,
            )
            session.add(finding)

        scan_run.finished_at = datetime.now(timezone.utc)
        if failures:
            scan_run.status = "partial" if all_raw_findings else "failed"
            scan_run.error_message = "; ".join(failures)
        else:
            scan_run.status = "completed"
        session.commit()
    finally:
        if repo_path:
            cleanup_repo(repo_path)

    return scan_run
