import json
import os
import shutil
import subprocess
import tempfile
import hashlib
from urllib.parse import urlparse
from datetime import datetime, timezone

from models import ScanRun, ScanToolRun, Finding
from code_context import extract_snippet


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

    try:
        return json.loads(result.stdout or "{}")
    except json.JSONDecodeError as error:
        raise ScannerError(f"{tool_name} không trả JSON hợp lệ") from error


def run_bandit(repo_path: str) -> list[dict]:
    try:
        data = _run_json_command(["bandit", "-r", repo_path, "-f", "json"], "Bandit", 300)
        # Bandit trả exit code khác 0 khi CÓ finding - vẫn phải đọc stdout
    except ScannerError:
        raise

    severity_map = {"HIGH": "high", "MEDIUM": "medium", "LOW": "low"}
    findings = []
    for item in data.get("results", []):
        rel_path = os.path.relpath(item["filename"], repo_path)
        findings.append({
            "tool": "bandit",
            "severity": severity_map.get(item.get("issue_severity", "LOW"), "low"),
            "title": item.get("issue_text", "Bandit finding"),
            "file_path": rel_path,
            "line_number": item.get("line_number"),
            "rule_id": item.get("test_id"),
            "raw": item,
        })
    return findings


def run_semgrep(repo_path: str) -> list[dict]:
    data = _run_json_command(["semgrep", "--config=auto", "--json", repo_path], "Semgrep", 300)

    # Semgrep dùng "ERROR"/"WARNING"/"INFO", không phải Critical/High/Medium/Low
    # trực tiếp -> quy đổi sang thang chung của hệ thống
    severity_map = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}
    findings = []
    for item in data.get("results", []):
        rel_path = os.path.relpath(item["path"], repo_path)
        sev_raw = item.get("extra", {}).get("severity", "INFO")
        findings.append({
            "tool": "semgrep",
            "severity": severity_map.get(sev_raw, "low"),
            "title": item.get("extra", {}).get("message", "Semgrep finding")[:200],
            "file_path": rel_path,
            "line_number": item.get("start", {}).get("line"),
            "rule_id": item.get("check_id"),
            "raw": item,
        })
    return findings


def run_osv_scanner(repo_path: str) -> list[dict]:
    data = _run_json_command(["osv-scanner", "--format", "json", "-r", repo_path], "OSV-Scanner", 180)

    findings = []
    for source_entry in data.get("results", []):
        source_path = os.path.relpath(source_entry["source"]["path"], repo_path)
        for pkg in source_entry.get("packages", []):
            pkg_name = pkg["package"]["name"]
            pkg_version = pkg["package"]["version"]

            # Lấy CVSS cao nhất trong các group để quyết định severity
            max_sev = 0.0
            for group in pkg.get("groups", []):
                try:
                    max_sev = max(max_sev, float(group.get("max_severity", 0)))
                except (TypeError, ValueError):
                    pass

            if max_sev >= 9:
                severity = "critical"
            elif max_sev >= 7:
                severity = "high"
            elif max_sev >= 4:
                severity = "medium"
            else:
                severity = "low"

            vuln_ids = [v.get("id", "") for v in pkg.get("vulnerabilities", [])][:3]
            findings.append({
                "tool": "osv-scanner",
                "severity": severity,
                "title": f"{pkg_name}=={pkg_version} dính lỗ hổng {', '.join(vuln_ids)}",
                "file_path": source_path,
                "line_number": None,  # lỗi ở cấp dependency, không có dòng cụ thể
                "rule_id": vuln_ids[0] if vuln_ids else None,
                "raw": pkg,
            })
    return findings


def normalize_dast_target(url: str) -> str:
    parsed = urlparse(url.strip())
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ScannerError("DAST Target URL phải là http:// hoặc https:// hợp lệ")
    if parsed.hostname in {"localhost", "127.0.0.1", "::1"}:
        return url.replace(parsed.hostname, "host.docker.internal", 1)
    return url


def run_zap_scan(target_url: str, profile: str = "baseline") -> list[dict]:
    """Run a passive baseline or an explicitly authorized active ZAP scan."""
    if profile not in {"baseline", "active"}:
        raise ScannerError("DAST profile không hợp lệ")
    target = normalize_dast_target(target_url)
    scan_script = "zap-full-scan.py" if profile == "active" else "zap-baseline.py"
    # Active mode uses Ajax Spider for modern SPAs such as OWASP Juice Shop.
    # ZAP's full scan has no active-scan limit by default, therefore cap both
    # the complete active phase and each rule so a web request always finishes.
    scan_options = (
        ["-m", "2", "-j", "-T", "2", "-z",
         "-config ascan.maxScanDurationInMins=5 -config ascan.maxRuleDurationInMins=1"]
        if profile == "active" else ["-m", "1"]
    )
    timeout = 720 if profile == "active" else 180
    with tempfile.TemporaryDirectory(prefix="secpipe_zap_") as report_dir:
        report_path = os.path.join(report_dir, "report.json")
        try:
            result = subprocess.run(["docker", "run", "--rm", "-v", f"{report_dir}:/zap/wrk:rw",
                            "zaproxy/zap-stable", scan_script, "-t", target,
                            "-J", "report.json", *scan_options],
                           capture_output=True, text=True, encoding="utf-8",
                           errors="replace", timeout=timeout)
        except (FileNotFoundError, subprocess.TimeoutExpired) as error:
            raise ScannerError(f"ZAP Docker không chạy được: {error}") from error
        if not os.path.isfile(report_path):
            diagnostic = (result.stderr or result.stdout or "").strip().replace("\n", " ")[-700:]
            message = "ZAP did not create a JSON report"
            if result.returncode:
                message += f" (exit code {result.returncode})"
            if diagnostic:
                message += f": {diagnostic}"
            raise ScannerError(message)
        with open(report_path, encoding="utf-8") as report_file:
            report = json.load(report_file)
    severity = {"3": "high", "2": "medium", "1": "low", "0": "low"}
    findings = []
    for site in report.get("site", []):
        for alert in site.get("alerts", []):
            for instance in alert.get("instances", [])[:10]:
                findings.append({"tool": "zap", "severity": severity.get(str(alert.get("riskcode")), "low"),
                    "title": alert.get("alert", "ZAP alert"), "file_path": instance.get("uri", target_url),
                    "line_number": None, "rule_id": alert.get("pluginid"), "raw": {"alert": alert, "instance": instance}})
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

    Raise exception nếu clone thất bại (để caller bắt và gọi
    telegram_notify.notify_scan_failure) - không tự nuốt lỗi ở đây.

    QUAN TRỌNG: chỉ tạo ScanRun SAU KHI clone thành công. Nếu tạo ScanRun
    trước rồi mới clone, lúc clone lỗi sẽ để lại 1 ScanRun RỖNG (0 finding)
    trong DB - lần diff kế tiếp sẽ hiểu nhầm toàn bộ finding của lần quét
    trước là "đã fix" (vì không thấy chúng trong lần quét rỗng này), dẫn tới
    báo cáo SAI là mọi thứ đã được fix trong khi thực ra là quét bị lỗi.
    """
    if scan_scope not in {"code", "dast"}:
        raise ScannerError("Scan scope không hợp lệ")
    if scan_run is None:
        # Used by direct callers. Background callers create a queued run first
        # so the dashboard can show progress while cloning the repository.
        repo_path = clone_repo(project.repo_url, token=project.github_token_enc or os.environ.get("GITHUB_TOKEN"))
        scan_run = ScanRun(
            project_id=project.id, commit_hash=commit_hash, trigger=trigger,
            created_at=datetime.now(timezone.utc), started_at=datetime.now(timezone.utc), status="running", scan_scope=scan_scope,
        )
        session.add(scan_run)
        session.commit()
    else:
        scan_run.status = "running"
        scan_run.started_at = datetime.now(timezone.utc)
        scan_run.error_message = None
        session.commit()
        try:
            repo_path = clone_repo(project.repo_url, token=project.github_token_enc or os.environ.get("GITHUB_TOKEN"))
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
            scanner_runs = (("zap", lambda: run_zap_scan(project.dast_target_url, project.dast_profile)),)
        else:
            scanner_runs = (("bandit", lambda: run_bandit(repo_path)), ("semgrep", lambda: run_semgrep(repo_path)), ("osv-scanner", lambda: run_osv_scanner(repo_path)))
        failures = []
        for tool_name, scanner in scanner_runs:
            tool_run = ScanToolRun(scan_run_id=scan_run.id, tool=tool_name, status="running")
            session.add(tool_run)
            session.commit()
            try:
                findings = scanner()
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

        for item in all_raw_findings:
            snippet = extract_snippet(repo_path, item["file_path"], item["line_number"])

            # fingerprint ổn định để logic diff nhận ra finding này ở lần quét sau
            fingerprint_source = f"{item['tool']}:{item['file_path']}:{item['line_number']}:{item['rule_id']}"
            fingerprint = hashlib.sha256(fingerprint_source.encode("utf-8")).hexdigest()

            finding = Finding(
                scan_run_id=scan_run.id,
                tool=item["tool"],
                severity=item["severity"],
                status="new",
                title=item["title"],
                file_path=item["file_path"],
                line_number=item["line_number"],
                rule_id=item["rule_id"],
                raw_output=json.dumps(item["raw"])[:5000],  # giới hạn độ dài
                code_snippet=snippet,
                fingerprint=fingerprint,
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
        cleanup_repo(repo_path)

    return scan_run
