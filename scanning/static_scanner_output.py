"""Read static scanner stdout and present safe tool diagnostics."""

import json
import subprocess

from .scan_errors import ScannerError


def run_json_command(command: list[str], tool_name: str, timeout: int, *, cwd: str | None = None,
                     run_interruptible, diagnostic) -> dict:
    try:
        result, _ = run_interruptible(command, timeout=timeout, cwd=cwd)
    except FileNotFoundError as error:
        raise ScannerError(f"{tool_name} chưa được cài đặt") from error
    except PermissionError as error:
        raise ScannerError(f"{tool_name} không chạy được vì hệ điều hành chặn quyền thực thi") from error
    except OSError as error:
        raise ScannerError(f"Không thể khởi động {tool_name} trên môi trường hiện tại") from error
    except subprocess.TimeoutExpired as error:
        raise ScannerError(f"{tool_name} timeout sau {timeout} giây") from error

    output = (result.stdout or "").strip()
    if not output:
        message = diagnostic(tool_name, result.stdout, result.stderr)
        code = f" (exit code {result.returncode})" if result.returncode else ""
        suffix = f": {message}" if message else ""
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

        message = diagnostic(tool_name, result.stdout, result.stderr)
        code = f" (exit code {result.returncode})" if result.returncode else ""
        suffix = f": {message}" if message else ""
        raise ScannerError(f"{tool_name} không trả JSON hợp lệ{code}{suffix}") from original_error


def _scanner_json_diagnostic(stdout: str | None, stderr: str | None, *, redact) -> str:
    """Return a bounded and redacted scanner diagnostic safe enough for the UI.

    JSON parse failures used to discard both streams and left the user with a
    generic message.  Scanner stderr normally identifies the broken file,
    Python syntax error, or incompatible scanner version needed to fix it.
    """
    combined = "\n".join(part for part in (stderr, stdout) if part).strip()
    if not combined:
        return ""
    useful, seen = [], set()
    for line in combined.splitlines():
        clean = line.strip()
        if not clean or not any(word in clean.lower() for word in (
                "error", "exception", "traceback", "syntax", "invalid", "failed", "warning")):
            continue
        marker = clean.casefold()
        if marker not in seen:
            seen.add(marker)
            useful.append(clean)
    source = " ".join((useful or combined.splitlines())[-4:])
    return redact(source)[:600]


def scanner_failure_diagnostic(tool_name: str, stdout: str | None, stderr: str | None, *, redact) -> str:
    """Return one actionable scanner error instead of an implementation traceback."""
    detail = "\n".join(part for part in (stderr, stdout) if part)
    normalized = " ".join(detail.casefold().split())
    if tool_name.casefold() == "semgrep":
        if any(marker in normalized for marker in (
                "semgrep.dev", "proxyerror", "maxretryerror", "connection refused",
                "connection reset", "name or service not known", "temporary failure in name resolution",
        )):
            return "Không tải được rule Semgrep (lỗi mạng tới semgrep.dev)."
        if any(marker in normalized for marker in (
                "certopensystemstore", "failed to create system store", "x509", "certificate verify",
        )):
            return "Không khởi động được Semgrep do lỗi chứng chỉ của môi trường."
    return _scanner_json_diagnostic(stdout, stderr, redact=redact)
