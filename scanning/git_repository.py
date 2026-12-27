"""Clone a validated repository at the requested revision and clean up its checkout."""

import base64
import logging
import os
import re
import shutil
import subprocess
import tempfile

from repository.repository_policy import RepositoryUrlError


def _git_failure_kind(stderr: str | None) -> str:
    message = (stderr or '').lower()
    if any(value in message for value in ('remote branch', 'couldn\'t find remote ref', 'unknown revision')):
        return 'branch'
    if any(value in message for value in ('could not resolve host', 'could not resolve proxy', 'name or service not known',
                                          'failed to connect', 'connection timed out', 'connection reset',
                                          'network is unreachable', 'schannel:', 'ssl certificate', 'certificate verify failed')):
        return 'network'
    if any(value in message for value in ('authentication failed', 'invalid username or token', 'bad credentials',
                                          'could not read username', 'http 401', 'error: 401')):
        return 'authentication'
    if any(value in message for value in ('could not create work tree', 'no space left on device',
                                          'unable to create file', 'destination path')):
        return 'workspace'
    if any(value in message for value in ('403', 'permission denied', 'access denied', 'not permitted')):
        return 'permission'
    if any(value in message for value in ('repository not found', 'not found', '404', 'does not appear to be a git repository')):
        return 'not_found'
    return 'unknown'


def _git_failure_message(kind: str) -> str:
    return {
        'branch': 'Không tìm thấy nhánh hoặc commit được yêu cầu trong repository.',
        'network': 'Không kết nối được Git server; kiểm tra mạng, DNS hoặc chứng chỉ HTTPS.',
        'authentication': 'GitHub từ chối xác thực; kiểm tra token còn hiệu lực và có quyền đọc repository.',
        'permission': 'Git server từ chối quyền truy cập; kiểm tra quyền đọc và chính sách repository.',
        'not_found': 'Không tìm thấy repository hoặc tài khoản không có quyền truy cập; kiểm tra URL và quyền đọc.',
        'workspace': 'Không thể tạo hoặc ghi thư mục quét; kiểm tra quyền và dung lượng ổ đĩa.',
    }.get(kind, 'Không thể clone repository; kiểm tra URL, quyền truy cập và kết nối.')


def _git_base_environment() -> dict:
    allowed = {"PATH", "HOME", "USERPROFILE", "SYSTEMROOT", "WINDIR", "COMSPEC",
               "TEMP", "TMP", "TMPDIR", "LANG", "LC_ALL", "LC_CTYPE",
               "SSL_CERT_FILE", "SSL_CERT_DIR", "SSH_AUTH_SOCK", "HTTP_PROXY",
               "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy"}
    env = {key: value for key, value in os.environ.items() if key in allowed}
    env.update(GIT_TERMINAL_PROMPT="0", GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
               GIT_CONFIG_COUNT="1", GIT_CONFIG_KEY_0="http.followRedirects", GIT_CONFIG_VALUE_0="false")
    return env


def clone_repo(repo_url: str, token: str = None, commit_hash: str | None = None, *, normalize_url) -> str:
    """
    Clone the latest branch state or the exact requested Git commit.

    HTTPS credentials are supplied through a temporary process environment.
    """
    preferred_failure = None
    try:
        repo_url = normalize_url(repo_url)
    except RepositoryUrlError as error:
        raise RuntimeError(str(error)) from error
    requested_commit = (commit_hash or "").strip().lower()
    if requested_commit and not re.fullmatch(r"[0-9a-f]{40}", requested_commit):
        raise RuntimeError("Commit hash từ webhook không hợp lệ.")
    try:
        tmp_dir = tempfile.mkdtemp(prefix="secpipe_scan_")
    except OSError:
        raise RuntimeError(_git_failure_message('workspace')) from None

    # Do not pass application secrets or inherited Git hooks/config to Git.
    git_env = _git_base_environment()
    if token and repo_url.startswith("https://github.com/"):
        if len(token) > 4096 or any(c in token for c in "\r\n\0"):
            shutil.rmtree(tmp_dir, ignore_errors=True)
            raise RuntimeError("PAT chỉ được dùng với repository GitHub HTTPS hợp lệ.")
        auth = base64.b64encode(f"x-access-token:{token}".encode("utf-8")).decode("ascii")
        git_env.update(GIT_CONFIG_COUNT="2", GIT_CONFIG_KEY_1="http.https://github.com/.extraheader",
                       GIT_CONFIG_VALUE_1=f"Authorization: Basic {auth}")

    try:
        result = subprocess.run(
            ["git", "clone", "--depth", "1", repo_url, tmp_dir],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120, env=git_env,
        )
        authenticated_failure = _git_failure_kind(result.stderr) if result.returncode != 0 else None
        if result.returncode != 0 and git_env.get("GIT_CONFIG_KEY_1") and authenticated_failure not in {'network', 'workspace', 'branch'}:
            # A stale PAT must not block a repository that is publicly readable.
            shutil.rmtree(tmp_dir)
            os.makedirs(tmp_dir)
            git_env.pop("GIT_CONFIG_KEY_1", None)
            git_env.pop("GIT_CONFIG_VALUE_1", None)
            git_env["GIT_CONFIG_COUNT"] = "1"
            result = subprocess.run(
                ["git", "clone", "--depth", "1", repo_url, tmp_dir],
                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120, env=git_env,
            )
            if result.returncode != 0 and authenticated_failure in {'authentication', 'permission'}:
                preferred_failure = authenticated_failure
    except FileNotFoundError:
        shutil.rmtree(tmp_dir, ignore_errors=True)
        logging.getLogger("scanning.pipeline").warning('Git clone failed: git_unavailable')
        raise RuntimeError('Không tìm thấy Git; hãy cài Git và kiểm tra PATH.') from None
    except subprocess.TimeoutExpired:
        shutil.rmtree(tmp_dir, ignore_errors=True)
        logging.getLogger("scanning.pipeline").warning('Git clone failed: timeout')
        raise RuntimeError('Kết nối Git hết thời gian; kiểm tra mạng rồi thử lại.') from None
    except OSError:
        shutil.rmtree(tmp_dir, ignore_errors=True)
        logging.getLogger("scanning.pipeline").warning('Git clone failed: process_or_workspace')
        raise RuntimeError('Không thể chạy Git hoặc truy cập thư mục quét; kiểm tra quyền hệ điều hành.') from None
    except Exception:
        shutil.rmtree(tmp_dir, ignore_errors=True)
        logging.getLogger("scanning.pipeline").warning('Git clone failed: unexpected_process_error')
        raise RuntimeError('Không thể chạy Git; kiểm tra cấu hình và kết nối.') from None
    if result.returncode != 0:
        shutil.rmtree(tmp_dir, ignore_errors=True)
        failure = _git_failure_kind(result.stderr)
        if failure != 'network' and preferred_failure:
            failure = preferred_failure
        logging.getLogger("scanning.pipeline").warning('Git clone failed: category=%s', failure)
        raise RuntimeError(_git_failure_message(failure))

    try:
        if requested_commit:
            head = subprocess.run(
                ["git", "-C", tmp_dir, "rev-parse", "HEAD"],
                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30, env=git_env,
            )
            checked_out_commit = head.stdout.strip().lower() if head.returncode == 0 else ""
            if checked_out_commit != requested_commit:
                fetched = subprocess.run(
                    ["git", "-C", tmp_dir, "fetch", "--depth", "1", "origin", requested_commit],
                    capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120, env=git_env,
                )
                checked_out = subprocess.run(
                    ["git", "-C", tmp_dir, "checkout", "--detach", "FETCH_HEAD"],
                    capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30, env=git_env,
                ) if fetched.returncode == 0 else None
                verified = subprocess.run(
                    ["git", "-C", tmp_dir, "rev-parse", "HEAD"],
                    capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30, env=git_env,
                ) if checked_out and checked_out.returncode == 0 else None
                checked_out_commit = verified.stdout.strip().lower() if verified and verified.returncode == 0 else ""
    except (OSError, subprocess.TimeoutExpired):
        shutil.rmtree(tmp_dir, ignore_errors=True)
        raise RuntimeError('Không thể tải commit từ Git; kiểm tra Git và kết nối.') from None
    except Exception:
        shutil.rmtree(tmp_dir, ignore_errors=True)
        raise RuntimeError('Không thể kiểm tra commit từ Git; hãy thử lại.') from None
    if requested_commit and checked_out_commit != requested_commit:
        shutil.rmtree(tmp_dir, ignore_errors=True)
        raise RuntimeError("Không tải được đúng commit từ webhook; lượt quét không được dùng code mới hơn.")

    return tmp_dir


def cleanup_repo(repo_path: str):
    """Xoá thư mục tạm sau khi quét xong - không giữ code người dùng lâu dài."""
    shutil.rmtree(repo_path, ignore_errors=True)
